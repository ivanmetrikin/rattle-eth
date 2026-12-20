//! RLPx, the eth wire protocol, and discv4 discovery.

use crate::chainspec::{Bootnode, ChainSpec};
use crate::hex;
use crate::keccak::{keccak256, Keccak256};
use crate::node::Node;
use crate::nodecrypto::{self, Aes, Ctr};
use crate::rlp::{self, Rlp};
use crate::secp256k1;
use crate::snappy;
use crate::u256::U256;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ETH_OFFSET: u64 = 16;

pub struct Identity {
    pub secret: U256,
    pub pubkey: [u8; 64],
}

impl Identity {
    pub fn load_or_create(path: &str) -> Result<Identity, String> {
        if std::fs::exists(path).unwrap_or(false) {
            let text = std::fs::read_to_string(path).map_err(|e| format!("nodekey: {e}"))?;
            let bytes = hex::decode(text.trim())?;
            if bytes.len() != 32 {
                return Err(String::from("nodekey length"));
            }
            let secret = U256::from_be_bytes(&bytes);
            return Identity::from_secret(secret);
        }
        loop {
            let rnd = nodecrypto::random_bytes(32);
            let secret = U256::from_be_bytes(&rnd);
            if let Ok(id) = Identity::from_secret(secret) {
                std::fs::write(path, hex::encode(&secret.to_be_bytes())).map_err(|e| format!("write nodekey: {e}"))?;
                return Ok(id);
            }
        }
    }

    fn from_secret(secret: U256) -> Result<Identity, String> {
        let (x, y) = secp256k1::public_key(secret).ok_or_else(|| String::from("bad node key"))?;
        let mut pubkey = [0u8; 64];
        pubkey[..32].copy_from_slice(&x);
        pubkey[32..].copy_from_slice(&y);
        Ok(Identity { secret, pubkey })
    }
}

struct Session {
    enc: Ctr,
    dec: Ctr,
    egress: Mac,
    ingress: Mac,
    snappy: bool,
}

struct Mac {
    aes: Aes,
    hash: Keccak256,
}

impl Mac {
    fn new(secret: &[u8], seed: Keccak256) -> Mac {
        Mac {
            aes: Aes::new(secret),
            hash: seed,
        }
    }

    fn header(&mut self, header: &[u8]) -> [u8; 16] {
        let sum = self.hash.clone().finalize();
        self.compute(&sum, header)
    }

    fn frame(&mut self, data: &[u8]) -> [u8; 16] {
        self.hash.update(data);
        let seed = self.hash.clone().finalize();
        let mut seed16 = [0u8; 16];
        seed16.copy_from_slice(&seed[..16]);
        self.compute(&seed, &seed16)
    }

    fn compute(&mut self, sum: &[u8; 32], seed: &[u8]) -> [u8; 16] {
        let mut block = [0u8; 16];
        block.copy_from_slice(&sum[..16]);
        let enc = self.aes.encrypt_block(&block);
        let mut mixed = [0u8; 16];
        for i in 0..16 {
            mixed[i] = enc[i] ^ seed[i];
        }
        self.hash.update(&mixed);
        let out = self.hash.clone().finalize();
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&out[..16]);
        mac
    }
}

pub fn listen(port: u16, identity: Identity, node: Arc<Mutex<Node>>) {
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(format!("0.0.0.0:{port}")) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("p2p bind: {e}");
                return;
            }
        };
        println!("rattle-eth p2p listening on {port}");
        loop {
            let Ok((stream, _)) = listener.accept() else {
                continue;
            };
            let node = node.clone();
            let secret = identity.secret;
            std::thread::spawn(move || {
                let _ = serve_peer(stream, secret, node, false, None);
            });
        }
    });
}

pub fn dial(addr: &str, remote_pub: [u8; 64], identity: &Identity, node: Arc<Mutex<Node>>) -> Result<String, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("dial {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| format!("timeout: {e}"))?;
    serve_peer(stream, identity.secret, node, true, Some(remote_pub))
}

fn serve_peer(
    mut stream: TcpStream,
    secret: U256,
    node: Arc<Mutex<Node>>,
    initiator: bool,
    remote: Option<[u8; 64]>,
) -> Result<String, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
    let mut session = handshake(&mut stream, secret, initiator, remote)?;
    let hello = hello_packet(&secret)?;
    write_msg(&mut stream, &mut session, 0, &hello)?;
    let (code, _) = read_msg(&mut stream, &mut session)?;
    if code != 0 {
        return Err(format!("expected hello, got {code}"));
    }
    session.snappy = true;
    let status = {
        let guard = node.lock().unwrap();
        status_packet(&guard)
    };
    write_msg(&mut stream, &mut session, ETH_OFFSET, &status)?;
    let (code, payload) = read_msg(&mut stream, &mut session)?;
    if code != ETH_OFFSET {
        return Err(format!("expected status, got {code}"));
    }
    let (peer_number, peer_head) = parse_status(&payload)?;
    let mut report = format!(
        "status ok peer_head={} peer_number={peer_number}",
        hex::encode_prefixed(&peer_head)
    );
    if initiator {
        let tip = fetch_tip(&mut stream, &mut session, peer_head)?;
        report.push_str(&format!(" {tip}"));
        let mut headers_total = 0usize;
        let mut bodies_total = 0usize;
        let mut imported_total = 0u64;
        let mut import_error = String::new();
        loop {
            let origin = {
                let guard = node.lock().unwrap();
                guard.head().header.number
            };
            if origin >= peer_number {
                break;
            }
            // A live peer can be millions of blocks ahead. Verify and import a
            // bounded prefix, and leave a longer catch-up to a later session.
            if peer_number > origin + 512 && imported_total >= 256 {
                break;
            }
            let headers = request_headers(&mut stream, &mut session, origin, 64)?;
            if headers.is_empty() {
                break;
            }
            headers_total += headers.len();
            let mut hashes = Vec::new();
            for raw in &headers {
                let item = rlp::decode(raw)?;
                let header = crate::block::Header::decode(&item)?;
                hashes.push(header.hash());
            }
            let bodies = request_bodies(&mut stream, &mut session, &hashes)?;
            bodies_total += bodies.len();
            match import_downloaded(&node, &headers, &bodies) {
                Ok(imported) => imported_total += imported,
                Err(e) => {
                    import_error = e;
                    break;
                }
            }
            if headers.len() < 2 {
                break;
            }
        }
        report.push_str(&format!(
            " headers={headers_total} bodies={bodies_total} imported={imported_total}"
        ));
        if !import_error.is_empty() {
            report.push_str(&format!(" import_error={import_error}"));
        }
    } else {
        // Serve a bounded request loop so a local peer can sync.
        for _ in 0..10_000 {
            let Ok((code, payload)) = read_msg(&mut stream, &mut session) else {
                break;
            };
            if code == 2 {
                let _ = write_msg(&mut stream, &mut session, 3, &rlp::encode(&Rlp::List(Vec::new())));
                continue;
            }
            if code == ETH_OFFSET + 3 {
                let reply = answer_headers(&node, &payload)?;
                write_msg(&mut stream, &mut session, ETH_OFFSET + 4, &reply)?;
            } else if code == ETH_OFFSET + 5 {
                let reply = answer_bodies(&node, &payload)?;
                write_msg(&mut stream, &mut session, ETH_OFFSET + 6, &reply)?;
            }
        }
    }
    Ok(report)
}

fn import_downloaded(node: &Arc<Mutex<Node>>, headers: &[Vec<u8>], bodies: &[Vec<u8>]) -> Result<u64, String> {
    let mut imported = 0u64;
    let mut guard = node.lock().unwrap();
    for (i, raw) in headers.iter().enumerate() {
        let item = rlp::decode(raw)?;
        let header = crate::block::Header::decode(&item)?;
        if header.number == 0 || guard.block_by_hash(&header.hash()).is_some() {
            continue;
        }
        if guard.head().header.number + 1 != header.number {
            break;
        }
        let body = bodies.get(i).ok_or_else(|| String::from("missing body"))?;
        let (txs, withdrawals) = crate::node::decode_body(body)?;
        let expect = header.hash();
        guard.import_payload(header, txs, withdrawals, Some(expect))?;
        imported += 1;
    }
    Ok(imported)
}

fn handshake(
    stream: &mut TcpStream,
    secret: U256,
    initiator: bool,
    remote: Option<[u8; 64]>,
) -> Result<Session, String> {
    let (x, y) = secp256k1::public_key(secret).ok_or_else(|| String::from("pubkey"))?;
    let mut local_pub = [0u8; 64];
    local_pub[..32].copy_from_slice(&x);
    local_pub[32..].copy_from_slice(&y);

    if initiator {
        let remote_pub = remote.ok_or_else(|| String::from("remote pubkey"))?;
        let nonce = nodecrypto::random_bytes(32);
        let eph = random_secret();
        let (ex, ey) = secp256k1::public_key(eph).ok_or_else(|| String::from("eph"))?;
        let token = secp256k1::ecdh_x(secret, &remote_pub).ok_or_else(|| String::from("static ecdh"))?;
        let mut signed = [0u8; 32];
        for i in 0..32 {
            signed[i] = token[i] ^ nonce[i];
        }
        let (recid, r, s) = secp256k1::sign(&signed, eph);
        let mut sig = [0u8; 65];
        sig[..32].copy_from_slice(&r.to_be_bytes());
        sig[32..64].copy_from_slice(&s.to_be_bytes());
        sig[64] = recid;
        let auth = Rlp::List(vec![
            Rlp::Bytes(sig.to_vec()),
            Rlp::Bytes(local_pub.to_vec()),
            Rlp::Bytes(nonce.clone()),
            Rlp::from_u64(4),
        ]);
        let packet = seal(&remote_pub, &rlp::encode(&auth))?;
        stream.write_all(&packet).map_err(|e| format!("auth write: {e}"))?;
        let ack = read_handshake(stream, secret)?;
        let ack_item = decode_rlp_prefix(&ack.1)?;
        let fields = ack_item.as_list()?;
        if fields.len() < 3 {
            return Err(String::from("short ack"));
        }
        let remote_eph = fields[0].as_bytes()?;
        if remote_eph.len() != 64 {
            return Err(String::from("ack pubkey"));
        }
        let mut remote_random = [0u8; 64];
        remote_random.copy_from_slice(remote_eph);
        let resp_nonce = fields[1].as_bytes()?.to_vec();
        return derive_session(eph, &remote_random, &nonce, &resp_nonce, &packet, &ack.0, true);
    }

    let (auth_packet, auth_plain) = read_handshake_pair(stream, secret)?;
    let auth = decode_rlp_prefix(&auth_plain)?;
    let fields = auth.as_list()?;
    if fields.len() < 4 {
        return Err(String::from("short auth"));
    }
    let sig = fields[0].as_bytes()?;
    if sig.len() != 65 {
        return Err(String::from("auth sig"));
    }
    let init_pub = fields[1].as_bytes()?;
    if init_pub.len() != 64 {
        return Err(String::from("auth pubkey"));
    }
    let mut remote_pub = [0u8; 64];
    remote_pub.copy_from_slice(init_pub);
    let nonce = fields[2].as_bytes()?.to_vec();
    let token = secp256k1::ecdh_x(secret, &remote_pub).ok_or_else(|| String::from("static ecdh"))?;
    let mut signed = [0u8; 32];
    for i in 0..32 {
        signed[i] = token[i] ^ nonce[i];
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    s.copy_from_slice(&sig[32..64]);
    let remote_random_bytes = secp256k1::recover_pubkey(
        &signed,
        sig[64],
        U256::from_be_bytes(&r),
        U256::from_be_bytes(&s),
    )
    .ok_or_else(|| String::from("auth recover"))?;
    let eph = random_secret();
    let (ex, ey) = secp256k1::public_key(eph).ok_or_else(|| String::from("eph"))?;
    let mut eph_pub = Vec::new();
    eph_pub.extend_from_slice(&ex);
    eph_pub.extend_from_slice(&ey);
    let resp_nonce = nodecrypto::random_bytes(32);
    let ack = Rlp::List(vec![
        Rlp::Bytes(eph_pub),
        Rlp::Bytes(resp_nonce.clone()),
        Rlp::from_u64(4),
    ]);
    let packet = seal(&remote_pub, &rlp::encode(&ack))?;
    stream.write_all(&packet).map_err(|e| format!("ack write: {e}"))?;
    derive_session(
        eph,
        &remote_random_bytes,
        &nonce,
        &resp_nonce,
        &auth_packet,
        &packet,
        false,
    )
}

fn derive_session(
    eph: U256,
    remote_random: &[u8; 64],
    init_nonce: &[u8],
    resp_nonce: &[u8],
    auth: &[u8],
    ack: &[u8],
    initiator: bool,
) -> Result<Session, String> {
    let ecdhe = secp256k1::ecdh_x(eph, remote_random).ok_or_else(|| String::from("ecdhe"))?;
    let mut nonce_cat = Vec::new();
    nonce_cat.extend_from_slice(resp_nonce);
    nonce_cat.extend_from_slice(init_nonce);
    let shared = nodecrypto::keccak_pair(&ecdhe, &keccak256(&nonce_cat));
    let aes = nodecrypto::keccak_pair(&ecdhe, &shared);
    let mac = nodecrypto::keccak_pair(&ecdhe, &aes);
    let mut mac1 = Keccak256::new();
    let mut seed1 = mac;
    for i in 0..32 {
        seed1[i] ^= resp_nonce[i];
    }
    mac1.update(&seed1);
    mac1.update(auth);
    let mut mac2 = Keccak256::new();
    let mut seed2 = mac;
    for i in 0..32 {
        seed2[i] ^= init_nonce[i];
    }
    mac2.update(&seed2);
    mac2.update(ack);
    let (egress, ingress) = if initiator { (mac1, mac2) } else { (mac2, mac1) };
    Ok(Session {
        enc: Ctr::new(&aes, [0u8; 16]),
        dec: Ctr::new(&aes, [0u8; 16]),
        egress: Mac::new(&mac, egress),
        ingress: Mac::new(&mac, ingress),
        snappy: false,
    })
}

fn seal(remote: &[u8; 64], plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = plain.to_vec();
    body.extend(std::iter::repeat(0u8).take(128));
    let overhead = 65 + 16 + 32;
    let size = (body.len() + overhead) as u16;
    let prefix = size.to_be_bytes();
    let enc = nodecrypto::ecies_encrypt(remote, &body, &prefix)?;
    let mut out = Vec::new();
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&enc);
    Ok(out)
}

fn read_handshake(stream: &mut TcpStream, secret: U256) -> Result<(Vec<u8>, Vec<u8>), String> {
    read_handshake_pair(stream, secret)
}

fn read_handshake_pair(stream: &mut TcpStream, secret: U256) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).map_err(|e| format!("auth size: {e}"))?;
    let size = u16::from_be_bytes(prefix) as usize;
    if size > 2048 {
        return Err(String::from("handshake too big"));
    }
    let mut packet = vec![0u8; size];
    stream.read_exact(&mut packet).map_err(|e| format!("auth body: {e}"))?;
    let plain = nodecrypto::ecies_decrypt(secret, &packet, &prefix)?;
    let mut full = Vec::new();
    full.extend_from_slice(&prefix);
    full.extend_from_slice(&packet);
    Ok((full, plain))
}

fn decode_rlp_prefix(data: &[u8]) -> Result<Rlp, String> {
    let (item, _) = rlp::decode_one(data)?;
    Ok(item)
}

fn write_msg(stream: &mut TcpStream, session: &mut Session, code: u64, payload: &[u8]) -> Result<(), String> {
    let data = if session.snappy {
        snappy::encode(payload)
    } else {
        payload.to_vec()
    };
    let mut frame = rlp::encode(&Rlp::from_u64(code));
    // message code is an RLP integer followed by the payload bytes, not wrapped in a list
    frame = Vec::new();
    append_code(&mut frame, code);
    frame.extend_from_slice(&data);
    let fsize = frame.len();
    let mut header = [0u8; 16];
    header[0] = ((fsize >> 16) & 0xff) as u8;
    header[1] = ((fsize >> 8) & 0xff) as u8;
    header[2] = (fsize & 0xff) as u8;
    header[3] = 0xc2;
    header[4] = 0x80;
    header[5] = 0x80;
    session.enc.xor(&mut header);
    let hmac = session.egress.header(&header);
    let pad = if fsize % 16 == 0 { 0 } else { 16 - (fsize % 16) };
    frame.resize(fsize + pad, 0);
    session.enc.xor(&mut frame);
    let fmac = session.egress.frame(&frame);
    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(&hmac);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&fmac);
    stream.write_all(&out).map_err(|e| format!("frame write: {e}"))
}

fn read_msg(stream: &mut TcpStream, session: &mut Session) -> Result<(u64, Vec<u8>), String> {
    let mut header = [0u8; 32];
    stream.read_exact(&mut header).map_err(|e| format!("header: {e}"))?;
    let want = session.ingress.header(&header[..16]);
    if want.as_slice() != &header[16..] {
        return Err(String::from("bad header mac"));
    }
    let mut head = [0u8; 16];
    head.copy_from_slice(&header[..16]);
    session.dec.xor(&mut head);
    let fsize = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
    let rsize = if fsize % 16 == 0 { fsize } else { fsize + 16 - (fsize % 16) };
    let mut frame = vec![0u8; rsize];
    stream.read_exact(&mut frame).map_err(|e| format!("frame: {e}"))?;
    let mut mac = [0u8; 16];
    stream.read_exact(&mut mac).map_err(|e| format!("frame mac: {e}"))?;
    let want = session.ingress.frame(&frame);
    if want != mac {
        return Err(String::from("bad frame mac"));
    }
    session.dec.xor(&mut frame);
    let plain = &frame[..fsize];
    let (code, rest) = read_code(plain)?;
    let payload = if session.snappy {
        snappy::decode(rest)?
    } else {
        rest.to_vec()
    };
    Ok((code, payload))
}

fn append_code(out: &mut Vec<u8>, code: u64) {
    if code == 0 {
        out.push(0x80);
    } else if code < 128 {
        out.push(code as u8);
    } else {
        let bytes = code.to_be_bytes();
        let mut i = 0;
        while i < 8 && bytes[i] == 0 {
            i += 1;
        }
        out.push(0x80 + (8 - i) as u8);
        out.extend_from_slice(&bytes[i..]);
    }
}

fn read_code(data: &[u8]) -> Result<(u64, &[u8]), String> {
    if data.is_empty() {
        return Err(String::from("empty frame"));
    }
    let b = data[0];
    if b < 0x80 {
        Ok((b as u64, &data[1..]))
    } else if b == 0x80 {
        Ok((0, &data[1..]))
    } else if b <= 0xb7 {
        let n = (b - 0x80) as usize;
        if data.len() < 1 + n {
            return Err(String::from("short code"));
        }
        let mut v = 0u64;
        for byte in &data[1..1 + n] {
            v = (v << 8) | *byte as u64;
        }
        Ok((v, &data[1 + n..]))
    } else {
        Err(String::from("bad code"))
    }
}

fn hello_packet(secret: &U256) -> Result<Vec<u8>, String> {
    let (x, y) = secp256k1::public_key(*secret).ok_or_else(|| String::from("pubkey"))?;
    let mut id = Vec::new();
    id.extend_from_slice(&x);
    id.extend_from_slice(&y);
    let caps = Rlp::List(vec![Rlp::List(vec![
        Rlp::Bytes(b"eth".to_vec()),
        Rlp::from_u64(69),
    ])]);
    Ok(rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(5),
        Rlp::Bytes(b"rattle-eth/0.2.0".to_vec()),
        caps,
        Rlp::from_u64(0),
        Rlp::Bytes(id),
    ])))
}

fn status_packet(node: &Node) -> Vec<u8> {
    let head = node.head();
    let (fork_hash, fork_next) = node.spec.fork_id(head.header.number, head.header.timestamp);
    rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(69),
        Rlp::from_u64(node.spec.chain_id),
        Rlp::Bytes(node.spec.genesis_hash.to_vec()),
        Rlp::List(vec![
            Rlp::Bytes(fork_hash.to_vec()),
            Rlp::from_u64(fork_next),
        ]),
        Rlp::from_u64(0),
        Rlp::from_u64(head.header.number),
        Rlp::Bytes(head.hash.to_vec()),
    ]))
}

fn parse_status(payload: &[u8]) -> Result<(u64, [u8; 32]), String> {
    let item = rlp::decode(payload)?;
    let fields = item.as_list()?;
    if fields.len() < 7 {
        return Err(String::from("short status"));
    }
    let number = fields[5].to_u64()?;
    let hash = fields[6].as_bytes()?;
    if hash.len() != 32 {
        return Err(String::from("status hash"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    Ok((number, out))
}

fn fetch_tip(
    stream: &mut TcpStream,
    session: &mut Session,
    peer_head: [u8; 32],
) -> Result<String, String> {
    let headers = request_headers_hash(stream, session, peer_head, 4, true)?;
    if headers.is_empty() {
        return Err(String::from("tip headers empty"));
    }
    let mut hashes = Vec::new();
    let mut tip_number = 0u64;
    let mut newer_parent = [0u8; 32];
    for (i, raw) in headers.iter().enumerate() {
        let item = rlp::decode(raw)?;
        let header = crate::block::Header::decode(&item)?;
        let hash = header.hash();
        if i == 0 {
            if hash != peer_head {
                return Err(String::from("tip hash mismatch"));
            }
            tip_number = header.number;
        } else if newer_parent != hash {
            return Err(String::from("tip parent mismatch"));
        }
        newer_parent = header.parent_hash;
        hashes.push(hash);
    }
    let bodies = request_bodies(stream, session, &hashes)?;
    if bodies.len() != headers.len() {
        return Err(String::from("tip bodies"));
    }
    Ok(format!(
        "tip_number={tip_number} tip_headers={} tip_bodies={} tip_hash={}",
        headers.len(),
        bodies.len(),
        hex::encode_prefixed(&peer_head)
    ))
}

fn read_eth_reply(
    stream: &mut TcpStream,
    session: &mut Session,
    want: u64,
) -> Result<Vec<u8>, String> {
    for _ in 0..512 {
        let (code, payload) = read_msg(stream, session)?;
        if code == want {
            return Ok(payload);
        }
        if code == 2 {
            write_msg(stream, session, 3, &rlp::encode(&Rlp::List(Vec::new())))?;
        } else if code == ETH_OFFSET + 3 {
            let reply = empty_eth_reply(&payload)?;
            write_msg(stream, session, ETH_OFFSET + 4, &reply)?;
        } else if code == ETH_OFFSET + 5 {
            let reply = empty_eth_reply(&payload)?;
            write_msg(stream, session, ETH_OFFSET + 6, &reply)?;
        }
    }
    Err(format!("expected eth message {want}"))
}

fn empty_eth_reply(payload: &[u8]) -> Result<Vec<u8>, String> {
    let item = rlp::decode(payload)?;
    let fields = item.as_list()?;
    let req_id = if fields.is_empty() {
        0
    } else {
        fields[0].to_u64().unwrap_or(0)
    };
    Ok(rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(req_id),
        Rlp::List(Vec::new()),
    ])))
}

fn request_headers(
    stream: &mut TcpStream,
    session: &mut Session,
    origin: u64,
    amount: u64,
) -> Result<Vec<Vec<u8>>, String> {
    let req = rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(1),
        Rlp::List(vec![
            Rlp::from_u64(origin),
            Rlp::from_u64(amount),
            Rlp::from_u64(0),
            Rlp::from_u64(0),
        ]),
    ]));
    write_msg(stream, session, ETH_OFFSET + 3, &req)?;
    let payload = read_eth_reply(stream, session, ETH_OFFSET + 4)?;
    let item = rlp::decode(&payload)?;
    let fields = item.as_list()?;
    if fields.len() < 2 {
        return Err(String::from("headers reply"));
    }
    let mut out = Vec::new();
    for header in fields[1].as_list()? {
        out.push(rlp::encode(header));
    }
    Ok(out)
}

fn request_headers_hash(
    stream: &mut TcpStream,
    session: &mut Session,
    origin: [u8; 32],
    amount: u64,
    reverse: bool,
) -> Result<Vec<Vec<u8>>, String> {
    let req = rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(3),
        Rlp::List(vec![
            Rlp::Bytes(origin.to_vec()),
            Rlp::from_u64(amount),
            Rlp::from_u64(0),
            Rlp::from_u64(if reverse { 1 } else { 0 }),
        ]),
    ]));
    write_msg(stream, session, ETH_OFFSET + 3, &req)?;
    let payload = read_eth_reply(stream, session, ETH_OFFSET + 4)?;
    let item = rlp::decode(&payload)?;
    let fields = item.as_list()?;
    if fields.len() < 2 {
        return Err(String::from("headers reply"));
    }
    let mut out = Vec::new();
    for header in fields[1].as_list()? {
        out.push(rlp::encode(header));
    }
    Ok(out)
}

fn request_bodies(
    stream: &mut TcpStream,
    session: &mut Session,
    hashes: &[[u8; 32]],
) -> Result<Vec<Vec<u8>>, String> {
    let mut list = Vec::new();
    for hash in hashes {
        list.push(Rlp::Bytes(hash.to_vec()));
    }
    let req = rlp::encode(&Rlp::List(vec![Rlp::from_u64(2), Rlp::List(list)]));
    write_msg(stream, session, ETH_OFFSET + 5, &req)?;
    let payload = read_eth_reply(stream, session, ETH_OFFSET + 6)?;
    let item = rlp::decode(&payload)?;
    let fields = item.as_list()?;
    let mut out = Vec::new();
    for body in fields[1].as_list()? {
        out.push(rlp::encode(body));
    }
    Ok(out)
}

fn answer_headers(node: &Arc<Mutex<Node>>, payload: &[u8]) -> Result<Vec<u8>, String> {
    let item = rlp::decode(payload)?;
    let fields = item.as_list()?;
    let req_id = fields[0].to_u64()?;
    let query = fields[1].as_list()?;
    let origin = match &query[0] {
        Rlp::Bytes(b) if b.len() == 32 => {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(b);
            let guard = node.lock().unwrap();
            guard.block_by_hash(&hash).map(|b| b.header.number).unwrap_or(0)
        }
        other => other.to_u64()?,
    };
    let amount = query[1].to_u64()?.min(192);
    let reverse = query[3].to_u64()? != 0;
    let guard = node.lock().unwrap();
    let mut headers = Vec::new();
    for i in 0..amount {
        let number = if reverse {
            origin.saturating_sub(i)
        } else {
            origin + i
        };
        if let Some(block) = guard.block_by_number(number) {
            headers.push(rlp::decode(&block.raw_header)?);
        } else {
            break;
        }
        if reverse && number == 0 {
            break;
        }
    }
    Ok(rlp::encode(&Rlp::List(vec![Rlp::from_u64(req_id), Rlp::List(headers)])))
}

fn answer_bodies(node: &Arc<Mutex<Node>>, payload: &[u8]) -> Result<Vec<u8>, String> {
    let item = rlp::decode(payload)?;
    let fields = item.as_list()?;
    let req_id = fields[0].to_u64()?;
    let guard = node.lock().unwrap();
    let mut bodies = Vec::new();
    for hash_item in fields[1].as_list()? {
        let bytes = hash_item.as_bytes()?;
        if bytes.len() != 32 {
            continue;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(bytes);
        if let Some(block) = guard.block_by_hash(&hash) {
            bodies.push(rlp::decode(&block.raw_body)?);
        }
    }
    Ok(rlp::encode(&Rlp::List(vec![Rlp::from_u64(req_id), Rlp::List(bodies)])))
}

fn random_secret() -> U256 {
    loop {
        let rnd = nodecrypto::random_bytes(32);
        let secret = U256::from_be_bytes(&rnd);
        if secp256k1::public_key(secret).is_some() {
            return secret;
        }
    }
}

pub fn discv4_ping(bind: &str, boot: &Bootnode, identity: &Identity) -> Result<String, String> {
    let socket = UdpSocket::bind(bind).map_err(|e| format!("udp bind: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| format!("udp timeout: {e}"))?;
    let packet = encode_ping(identity, boot)?;
    let addr = format!(
        "{}.{}.{}.{}:{}",
        boot.ip[0], boot.ip[1], boot.ip[2], boot.ip[3], boot.port
    );
    socket
        .send_to(&packet, &addr)
        .map_err(|e| format!("udp send: {e}"))?;
    let mut buf = [0u8; 1280];
    let (n, from) = socket.recv_from(&mut buf).map_err(|e| format!("udp recv: {e}"))?;
    let kind = verify_packet(&buf[..n])?;
    Ok(format!("pong kind={kind} from={from} bytes={n}"))
}

pub fn discv4_find(bind: &str, boot: &Bootnode, identity: &Identity) -> Result<Vec<Bootnode>, String> {
    let _ = discv4_ping(bind, boot, identity)?;
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| format!("udp timeout: {e}"))?;
    let packet = encode_findnode(identity, &identity.pubkey)?;
    let addr = format!(
        "{}.{}.{}.{}:{}",
        boot.ip[0], boot.ip[1], boot.ip[2], boot.ip[3], boot.port
    );
    socket
        .send_to(&packet, &addr)
        .map_err(|e| format!("udp send: {e}"))?;
    let mut found = Vec::new();
    let mut buf = [0u8; 1280];
    for _ in 0..4 {
        let Ok((n, _)) = socket.recv_from(&mut buf) else {
            break;
        };
        if let Ok(nodes) = parse_neighbors(&buf[..n]) {
            found.extend(nodes);
        }
    }
    Ok(found)
}

fn encode_ping(identity: &Identity, boot: &Bootnode) -> Result<Vec<u8>, String> {
    let now = unix_now() + 60;
    let from = endpoint([0, 0, 0, 0], 0, 0);
    let to = endpoint(boot.ip, boot.port, boot.port);
    let body = rlp::encode(&Rlp::List(vec![
        Rlp::from_u64(4),
        from,
        to,
        Rlp::from_u64(now),
    ]));
    sign_packet(identity, 1, &body)
}

fn encode_findnode(identity: &Identity, target: &[u8; 64]) -> Result<Vec<u8>, String> {
    let body = rlp::encode(&Rlp::List(vec![
        Rlp::Bytes(target.to_vec()),
        Rlp::from_u64(unix_now() + 60),
    ]));
    sign_packet(identity, 3, &body)
}

fn sign_packet(identity: &Identity, kind: u8, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut signed = Vec::new();
    signed.push(kind);
    signed.extend_from_slice(body);
    let hash = keccak256(&signed);
    let (recid, r, s) = secp256k1::sign(&hash, identity.secret);
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&r.to_be_bytes());
    sig[32..64].copy_from_slice(&s.to_be_bytes());
    sig[64] = recid;
    let mut rest = Vec::new();
    rest.extend_from_slice(&sig);
    rest.extend_from_slice(&signed);
    let mac = keccak256(&rest);
    let mut packet = Vec::new();
    packet.extend_from_slice(&mac);
    packet.extend_from_slice(&rest);
    Ok(packet)
}

fn verify_packet(packet: &[u8]) -> Result<u8, String> {
    if packet.len() < 32 + 65 + 1 {
        return Err(String::from("short discovery packet"));
    }
    let mac = keccak256(&packet[32..]);
    if mac.as_slice() != &packet[..32] {
        return Err(String::from("discovery mac"));
    }
    Ok(packet[32 + 65])
}

fn parse_neighbors(packet: &[u8]) -> Result<Vec<Bootnode>, String> {
    let kind = verify_packet(packet)?;
    if kind != 4 {
        return Ok(Vec::new());
    }
    let body = &packet[32 + 65 + 1..];
    let item = decode_rlp_prefix(body)?;
    let fields = item.as_list()?;
    let mut out = Vec::new();
    for node in fields[0].as_list()? {
        let f = node.as_list()?;
        if f.len() < 4 {
            continue;
        }
        let ip = f[0].as_bytes()?;
        if ip.len() != 4 {
            continue;
        }
        let id = f[3].as_bytes()?;
        if id.len() != 64 {
            continue;
        }
        let mut pubkey = [0u8; 64];
        pubkey.copy_from_slice(id);
        out.push(Bootnode {
            ip: [ip[0], ip[1], ip[2], ip[3]],
            port: f[1].to_u64()? as u16,
            pubkey,
        });
    }
    Ok(out)
}

fn endpoint(ip: [u8; 4], udp: u16, tcp: u16) -> Rlp {
    Rlp::List(vec![
        Rlp::Bytes(ip.to_vec()),
        Rlp::from_u64(udp as u64),
        Rlp::from_u64(tcp as u64),
    ])
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn spawn_discovery(port: u16, identity: Identity, spec: ChainSpec) {
    std::thread::spawn(move || {
        let bind = format!("0.0.0.0:{port}");
        for boot in &spec.bootnodes {
            match discv4_ping(&bind, boot, &identity) {
                Ok(msg) => println!("discv4 {} {msg}", spec.name),
                Err(e) => println!("discv4 {} ping failed: {e}", spec.name),
            }
        }
    });
}
