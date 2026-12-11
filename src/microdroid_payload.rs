#[cfg(all(target_os = "android", not(test)))]
mod microdroid_payload {
    use crate::pqc_engine::EnclaveRng;
    use crate::protocol_v2::secure_zeroize;
    use crate::{AegisPqVsockHeader, SockAddrVm, AEGIS_VSOCK_PORT, AF_VSOCK};
    use core::ffi::c_void;
    use core::mem::{size_of, transmute};
    use core::panic::PanicInfo;
    use fips203::ml_kem_1024;
    use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

    const SOCK_STREAM: i32 = 1;
    const VMADDR_CID_ANY: u32 = u32::MAX;
    const RTLD_NOW: i32 = 2;

    const OP_PUBKEY: u8 = 0x01;
    const OP_SIGN: u8 = 0x02;
    const OP_VERIFY: u8 = 0x03;
    const OP_KEM_BUNDLE: u8 = 0x04;
    const OP_KEM_ENCAPS: u8 = 0x05;
    const OP_KEM_DECAPS: u8 = 0x06;
    const OP_ATTEST: u8 = 0x07;
    const OP_QUIT: u8 = 0xFF;

    const SIG_LEN: usize = 4627;
    const EK_LEN: usize = 1568;
    const CT_LEN: usize = 1568;
    const SS_LEN: usize = 32;
    const CHALLENGE_LEN: usize = 32;
    const MAX_REQ_LEN: usize = 16384;

    static mut REQ_BUF: [u8; MAX_REQ_LEN] = [0u8; MAX_REQ_LEN];

    type GetVmInstanceSecretFn = unsafe extern "C" fn(*const c_void, usize, *mut c_void, usize);

    extern "C" {
        fn dlopen(filename: *const u8, flag: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
        fn getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize;
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn accept(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    fn write_all(fd: i32, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            let n = unsafe { write(fd, data.as_ptr() as *const c_void, data.len()) };
            if n <= 0 || (n as usize) > data.len() {
                return false;
            }
            data = &data[n as usize..];
        }
        true
    }

    fn read_exact(fd: i32, mut buf: &mut [u8]) -> bool {
        while !buf.is_empty() {
            let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n <= 0 || (n as usize) > buf.len() {
                return false;
            }
            buf = &mut buf[n as usize..];
        }
        true
    }

    fn log_stdout(msg: &[u8]) {
        let _ = write_all(1, msg);
    }

    fn fill_random(mut buf: &mut [u8]) -> bool {
        while !buf.is_empty() {
            let n = unsafe { getrandom(buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if n <= 0 || (n as usize) > buf.len() {
                return false;
            }
            buf = &mut buf[n as usize..];
        }
        true
    }

    fn lookup_symbol(sym_name: &[u8]) -> *mut c_void {
        unsafe {
            let h_main = dlopen(core::ptr::null(), RTLD_NOW);
            if !h_main.is_null() {
                let p = dlsym(h_main, sym_name.as_ptr());
                if !p.is_null() {
                    return p;
                }
            }
            let h_payload = dlopen(b"libvm_payload.so\0".as_ptr(), RTLD_NOW);
            if !h_payload.is_null() {
                let p = dlsym(h_payload, sym_name.as_ptr());
                if !p.is_null() {
                    return p;
                }
            }
            core::ptr::null_mut()
        }
    }

    #[repr(C)]
    struct AegisVmAttestationResult {
        _opaque: [u8; 0],
    }

    type RequestAttestationFn = unsafe extern "C" fn(
        challenge: *const u8,
        challenge_len: usize,
        out_result: *mut *mut AegisVmAttestationResult,
    ) -> i32;

    type FreeAttestationResultFn = unsafe extern "C" fn(result: *mut AegisVmAttestationResult);

    fn request_vm_attestation_present(challenge: &[u8]) -> bool {
        let sym = lookup_symbol(b"AVmPayload_requestAttestation\0");
        if sym.is_null() {
            return false;
        }
        let mut res: *mut AegisVmAttestationResult = core::ptr::null_mut();
        let rc = unsafe {
            let req_fn: RequestAttestationFn = transmute(sym);
            req_fn(challenge.as_ptr(), challenge.len(), &mut res)
        };
        let free_sym = lookup_symbol(b"AVmPayload_freeAttestationResult\0");
        if !free_sym.is_null() && !res.is_null() {
            unsafe {
                let free_fn: FreeAttestationResultFn = transmute(free_sym);
                free_fn(res);
            }
        }
        rc == 0
    }

    fn derive_sealed_seed(label: &[u8], out: &mut [u8; 32]) -> bool {
        let sym = lookup_symbol(b"AVmPayload_getVmInstanceSecret\0");
        if sym.is_null() {
            return false;
        }
        unsafe {
            let get_secret: GetVmInstanceSecretFn = transmute(sym);
            get_secret(
                label.as_ptr() as *const c_void,
                label.len(),
                out.as_mut_ptr() as *mut c_void,
                out.len(),
            );
        }
        out.iter().any(|&b| b != 0)
    }

    fn send_framed(fd: i32, body: &[u8]) -> bool {
        let Ok(body_len) = u32::try_from(body.len()) else {
            return false;
        };
        let mut nonce = [0u8; 12];
        if !fill_random(&mut nonce) {
            return false;
        }
        let hdr = AegisPqVsockHeader::new(body_len, nonce).to_bytes();
        write_all(fd, &hdr) && write_all(fd, body)
    }

    #[no_mangle]
    pub extern "C" fn rust_eh_personality() {}

    #[no_mangle]
    pub extern "C" fn AVmPayload_main() -> i32 {
        let mut seed = [0u8; 32];
        if !derive_sealed_seed(b"AEGIS-CNSA2-SEALED-ROOT-V1", &mut seed) {
            log_stdout(b"AEGIS_PKVM_ERR: AVmPayload_getVmInstanceSecret unavailable\n");
            return 10;
        }
        let mut rng = EnclaveRng::from_seed(seed);
        secure_zeroize(&mut seed);

        let (dsa_pk, dsa_sk) = match ml_dsa_87::KG::try_keygen_with_rng(&mut rng) {
            Ok(pair) => pair,
            Err(_) => return 11,
        };
        let pk_bytes = dsa_pk.into_bytes();
        let dsa_pk = match ml_dsa_87::PublicKey::try_from_bytes(pk_bytes) {
            Ok(pk) => pk,
            Err(_) => {
                let mut sk = dsa_sk.into_bytes();
                secure_zeroize(&mut sk);
                return 12;
            }
        };

        let (kem_ek, kem_dk) = match ml_kem_1024::KG::try_keygen_with_rng(&mut rng) {
            Ok(pair) => pair,
            Err(_) => {
                let mut sk = dsa_sk.into_bytes();
                secure_zeroize(&mut sk);
                return 13;
            }
        };
        let ek_bytes = kem_ek.into_bytes();

        let mut kem_bundle = [0u8; EK_LEN + SIG_LEN];
        kem_bundle[..EK_LEN].copy_from_slice(&ek_bytes);
        match dsa_sk.try_sign_with_rng(&mut rng, &ek_bytes, b"") {
            Ok(mut ek_sig) => {
                kem_bundle[EK_LEN..].copy_from_slice(&ek_sig);
                secure_zeroize(&mut ek_sig);
            }
            Err(_) => {
                let mut sk = dsa_sk.into_bytes();
                let mut dk = kem_dk.into_bytes();
                secure_zeroize(&mut sk);
                secure_zeroize(&mut dk);
                return 14;
            }
        }

        let lfd = unsafe { socket(AF_VSOCK as i32, SOCK_STREAM, 0) };
        if lfd < 0 {
            let mut sk = dsa_sk.into_bytes();
            let mut dk = kem_dk.into_bytes();
            secure_zeroize(&mut sk);
            secure_zeroize(&mut dk);
            return 1;
        }

        let addr = SockAddrVm {
            svm_family: AF_VSOCK,
            svm_reserved1: 0,
            svm_port: AEGIS_VSOCK_PORT,
            svm_cid: VMADDR_CID_ANY,
            svm_flags: 0,
            svm_zero: [0; 3],
        };

        if unsafe { bind(lfd, &addr as *const SockAddrVm as *const c_void, size_of::<SockAddrVm>() as u32) } < 0
            || unsafe { listen(lfd, 8) } < 0
        {
            unsafe { close(lfd) };
            let mut sk = dsa_sk.into_bytes();
            let mut dk = kem_dk.into_bytes();
            secure_zeroize(&mut sk);
            secure_zeroize(&mut dk);
            return 2;
        }

        log_stdout(b"AEGIS_PKVM_ATTEST_READY: Secretkeeper CNSA2 port=50001\n");

        let mut exit_code = 0;

        loop {
            let cfd = unsafe { accept(lfd, core::ptr::null_mut(), core::ptr::null_mut()) };
            if cfd < 0 {
                exit_code = 4;
                break;
            }

            let mut len_be = [0u8; 4];
            if !read_exact(cfd, &mut len_be) {
                unsafe { close(cfd) };
                continue;
            }
            let req_len = u32::from_be_bytes(len_be) as usize;
            if req_len == 0 || req_len > MAX_REQ_LEN {
                let _ = send_framed(cfd, b"ERR_BAD_FRAME");
                unsafe { close(cfd) };
                continue;
            }
            let ok_read = unsafe {
                let slice = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(REQ_BUF).cast::<u8>(), req_len);
                read_exact(cfd, slice)
            };
            if !ok_read {
                let _ = send_framed(cfd, b"ERR_BAD_FRAME");
                unsafe { close(cfd) };
                continue;
            }

            let op = unsafe { *core::ptr::addr_of!(REQ_BUF).cast::<u8>() };
            let payload: &[u8] = unsafe {
                core::slice::from_raw_parts(core::ptr::addr_of!(REQ_BUF).cast::<u8>().add(1), req_len - 1)
            };

            match op {
                OP_PUBKEY => {
                    let _ = send_framed(cfd, &pk_bytes);
                }
                OP_SIGN => {
                    let mut s = [0u8; 32];
                    if !fill_random(&mut s) {
                        let _ = send_framed(cfd, b"ERR_RNG");
                    } else {
                        let mut op_rng = EnclaveRng::from_seed(s);
                        secure_zeroize(&mut s);
                        match dsa_sk.try_sign_with_rng(&mut op_rng, payload, b"AEGIS_OP_SIGN_V1") {
                            Ok(mut sig) => {
                                let _ = send_framed(cfd, &sig);
                                secure_zeroize(&mut sig);
                            }
                            Err(_) => {
                                let _ = send_framed(cfd, b"ERR_SIGN");
                            }
                        }
                    }
                }
                OP_VERIFY => {
                    if payload.len() <= SIG_LEN {
                        let _ = send_framed(cfd, b"VERIFY_FAIL");
                    } else {
                        let mut sig = [0u8; SIG_LEN];
                        sig.copy_from_slice(&payload[..SIG_LEN]);
                        let msg = &payload[SIG_LEN..];
                        if dsa_pk.verify(msg, &sig, b"AEGIS_ATTEST_V1") {
                            let _ = send_framed(cfd, b"VERIFY_OK");
                        } else {
                            let _ = send_framed(cfd, b"VERIFY_FAIL");
                        }
                    }
                }
                OP_KEM_BUNDLE => {
                    let _ = send_framed(cfd, &kem_bundle);
                }
                OP_KEM_ENCAPS => {
                    if payload.len() != EK_LEN {
                        let _ = send_framed(cfd, b"ERR_BAD_EK");
                    } else {
                        let mut peer_ek_bytes = [0u8; EK_LEN];
                        peer_ek_bytes.copy_from_slice(payload);
                        let mut s = [0u8; 32];
                        if !fill_random(&mut s) {
                            let _ = send_framed(cfd, b"ERR_RNG");
                        } else {
                            let mut op_rng = EnclaveRng::from_seed(s);
                            secure_zeroize(&mut s);
                            match ml_kem_1024::EncapsKey::try_from_bytes(peer_ek_bytes)
                                .and_then(|ek| ek.try_encaps_with_rng(&mut op_rng))
                            {
                                Ok((ss, ct)) => {
                                    let mut out = [0u8; CT_LEN + SS_LEN];
                                    let ct_b = ct.into_bytes();
                                    let mut ss_b = ss.into_bytes();
                                    out[..CT_LEN].copy_from_slice(&ct_b);
                                    out[CT_LEN..].copy_from_slice(&ss_b);
                                    let _ = send_framed(cfd, &out);
                                    secure_zeroize(&mut ss_b);
                                    secure_zeroize(&mut out[CT_LEN..]);
                                }
                                Err(_) => {
                                    let _ = send_framed(cfd, b"ERR_ENCAPS");
                                }
                            }
                        }
                    }
                }
                OP_KEM_DECAPS => {
                    if payload.len() != CT_LEN {
                        let _ = send_framed(cfd, b"ERR_BAD_CT");
                    } else {
                        let mut ct_bytes = [0u8; CT_LEN];
                        ct_bytes.copy_from_slice(payload);
                        match ml_kem_1024::CipherText::try_from_bytes(ct_bytes)
                            .and_then(|ct| kem_dk.try_decaps(&ct))
                        {
                            Ok(ss) => {
                                let mut ss_b = ss.into_bytes();
                                let _ = send_framed(cfd, &ss_b);
                                secure_zeroize(&mut ss_b);
                            }
                            Err(_) => {
                                let _ = send_framed(cfd, b"ERR_DECAPS");
                            }
                        }
                    }
                }
                OP_ATTEST => {
                    if payload.len() != CHALLENGE_LEN {
                        let _ = send_framed(cfd, b"ERR_BAD_CHALLENGE");
                    } else {
                        let mut quote_msg = [0u8; CHALLENGE_LEN + 64];
                        quote_msg[..CHALLENGE_LEN].copy_from_slice(payload);
                        quote_msg[CHALLENGE_LEN..CHALLENGE_LEN + 64].copy_from_slice(&pk_bytes[..64]);

                        let mut s = [0u8; 32];
                        if !fill_random(&mut s) {
                            let _ = send_framed(cfd, b"ERR_RNG");
                        } else {
                            let mut op_rng = EnclaveRng::from_seed(s);
                            secure_zeroize(&mut s);
                            match dsa_sk.try_sign_with_rng(&mut op_rng, &quote_msg, b"AEGIS_ATTEST_V1") {
                                Ok(mut sig) => {
                                    let avf_attested = request_vm_attestation_present(payload);
                                    let note: &[u8] = if avf_attested {
                                        b"SEALED_QUOTE_AVF_V1"
                                    } else {
                                        b"SEALED_QUOTE_V1_NO_AVF"
                                    };
                                    let mut body = [0u8; 64 + SIG_LEN];
                                    body[..note.len()].copy_from_slice(note);
                                    body[note.len()..note.len() + SIG_LEN].copy_from_slice(&sig);
                                    let _ = send_framed(cfd, &body[..note.len() + SIG_LEN]);
                                    secure_zeroize(&mut sig);
                                }
                                Err(_) => {
                                    let _ = send_framed(cfd, b"ERR_ATTEST_SIGN");
                                }
                            }
                        }
                    }
                }
                OP_QUIT => {
                    let _ = send_framed(cfd, b"AEGIS_PKVM_SHUTDOWN_OK\n");
                    unsafe { close(cfd) };
                    break;
                }
                _ => {
                    let _ = send_framed(cfd, b"ERR_UNKNOWN_OP");
                }
            }
            unsafe {
                let used = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(REQ_BUF).cast::<u8>(), req_len);
                secure_zeroize(used);
            }

            unsafe { close(cfd) };
        }

        let mut sk = dsa_sk.into_bytes();
        let mut dk = kem_dk.into_bytes();
        secure_zeroize(&mut sk);
        secure_zeroize(&mut dk);
        unsafe { close(lfd) };
        exit_code
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        log_stdout(b"AEGIS_PKVM_PQC_PANIC\n");
        loop {}
    }
}
