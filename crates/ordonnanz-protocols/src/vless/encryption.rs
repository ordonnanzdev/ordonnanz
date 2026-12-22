//! Native, single-key, full 1-RTT VLESS Encryption. Application bytes are
//! accepted only after hybrid key confirmation and authenticated padding.

use std::{collections::HashSet, io, sync::Mutex};

use ordonnanz_core::crypto::{
    Aead, AeadAlgorithm, Secret,
    pq::{MlKem768Key, ml_kem_768_encapsulate},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

mod context;
mod stream;
pub use ordonnanz_core::vless_encryption::{ClientKey, parse};
pub use stream::EncryptedStream;

const CLIENT_SHARE: usize = 1184 + 32;
const SERVER_SHARE: usize = 1088 + 32;
const TAG: usize = 16;
const LAST_NONCE: [u8; 12] = [255; 12];

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unauthenticated VLESS Encryption handshake or record",
    )
}

fn entropy<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut_slice())
        .map_err(|_| io::Error::other("secure randomness unavailable"))?;
    Ok(bytes)
}

enum ServerSecret {
    X25519(StaticSecret),
    MlKem(Box<MlKem768Key>),
}

/// An acceptor's handshake credential and its replay state. Reuse an instance
/// for all connections using the credential, and rotate before its replay
/// capacity is exhausted. A deployment must provision a fresh key on restart.
pub struct ServerKey {
    secret: ServerSecret,
    accepted: Mutex<HashSet<[u8; 32]>>,
}

impl ServerKey {
    /// Build an acceptor credential from a 32-byte X25519 secret or a
    /// 64-byte ML-KEM-768 seed. The caller owns and clears the seed.
    ///
    /// # Errors
    /// Rejects any other seed length.
    pub fn from_seed(seed: &[u8]) -> io::Result<Self> {
        let secret = match seed.len() {
            32 => ServerSecret::X25519(StaticSecret::from(
                <[u8; 32]>::try_from(seed).map_err(|_| invalid())?,
            )),
            64 => ServerSecret::MlKem(Box::new(MlKem768Key::from_seed(
                seed.try_into().map_err(|_| invalid())?,
            ))),
            _ => return Err(invalid()),
        };
        Ok(Self {
            secret,
            accepted: Mutex::new(HashSet::new()),
        })
    }

    fn reserve(&self, iv: &[u8; 16], key: &Secret) -> io::Result<()> {
        let mut input = Zeroizing::new([0; 48]);
        input[..16].copy_from_slice(iv);
        input[16..].copy_from_slice(key.expose());
        let fingerprint = blake3::derive_key(
            "Ordonnanz VLESS Encryption server handshake replay identifier",
            input.as_slice(),
        );
        let mut accepted = self.accepted.lock().map_err(|_| invalid())?;
        if accepted.len() >= 1_048_576 {
            return Err(io::Error::other(
                "VLESS Encryption credential must be rotated",
            ));
        }
        if !accepted.insert(fingerprint) {
            return Err(invalid());
        }
        Ok(())
    }
}

fn x25519_shared(secret: &StaticSecret, bytes: &[u8]) -> io::Result<Secret> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| invalid())?;
    if bytes[31] > 127 {
        return Err(invalid());
    }
    let shared = secret.diffie_hellman(&PublicKey::from(bytes));
    if !shared.was_contributory() {
        return Err(invalid());
    }
    Ok(Secret::new(shared.as_bytes().as_slice()))
}

fn ephemeral() -> io::Result<StaticSecret> {
    Ok(StaticSecret::from(*entropy::<32>()?))
}

struct Cipher {
    aead: Aead,
    nonce: u128,
}

impl Cipher {
    fn new(context: &[u8], key: &[u8], algorithm: AeadAlgorithm) -> io::Result<Self> {
        let key = Zeroizing::new(context::derive_key(context, key));
        let aead = Aead::new(algorithm, key.as_slice()).map_err(|_| invalid())?;
        Ok(Self { aead, nonce: 0 })
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        self.nonce += 1;
        if self.nonce >= (1 << 96) - 1 {
            self.nonce = (1 << 96) - 1;
            return Err(invalid());
        }
        self.nonce.to_be_bytes()[4..]
            .try_into()
            .map_err(|_| invalid())
    }

    fn seal(&mut self, data: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        self.aead.encrypt(&nonce, aad, data).map_err(|_| invalid())
    }

    fn open(&mut self, data: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        self.aead.decrypt(&nonce, aad, data).map_err(|_| invalid())
    }
}

fn combine(kem: &Secret, x25519: &Secret, initial: &Secret) -> Zeroizing<[u8; 96]> {
    let mut united = Zeroizing::new([0; 96]);
    united[..32].copy_from_slice(kem.expose());
    united[32..64].copy_from_slice(x25519.expose());
    united[64..].copy_from_slice(initial.expose());
    united
}

async fn read_bytes(io: &mut (impl AsyncRead + Unpin), len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    io.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn decode_len(plain: &[u8]) -> io::Result<usize> {
    Ok(u16::from_be_bytes(plain.try_into().map_err(|_| invalid())?).into())
}

fn write_padding(out: &mut Vec<u8>, cipher: &mut Cipher) -> io::Result<()> {
    const PADDING: [u8; 64] = [0; 64];
    out.extend(cipher.seal(&((PADDING.len() + TAG) as u16).to_be_bytes(), &[])?);
    out.extend(cipher.seal(&PADDING, &[])?);
    Ok(())
}

async fn read_padding(io: &mut (impl AsyncRead + Unpin), cipher: &mut Cipher) -> io::Result<()> {
    let len = decode_len(&cipher.open(&read_bytes(io, 2 + TAG).await?, &[])?)?;
    if len < TAG {
        return Err(invalid());
    }
    cipher.open(&read_bytes(io, len).await?, &[])?;
    Ok(())
}

/// Complete a client handshake before returning the encrypted application stream.
///
/// # Errors
/// Returns I/O, key validation and authentication errors without retrying in plaintext.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    key: &ClientKey,
) -> io::Result<EncryptedStream<S>> {
    let iv = entropy::<16>()?;
    let (relay, handshake_secret) = if key.as_bytes().len() == 32 {
        let secret = ephemeral()?;
        (
            PublicKey::from(&secret).as_bytes().to_vec(),
            x25519_shared(&secret, key.as_bytes())?,
        )
    } else {
        let (ciphertext, shared) = ml_kem_768_encapsulate(key.as_bytes()).map_err(|_| invalid())?;
        (ciphertext.to_vec(), shared)
    };
    let algorithm = AeadAlgorithm::Aes256Gcm;
    let mut handshake = Cipher::new(iv.as_slice(), handshake_secret.expose(), algorithm)?;
    let kem = MlKem768Key::generate().map_err(|_| invalid())?;
    let classical = ephemeral()?;
    let mut client_share = kem.public_key().to_vec();
    client_share.extend_from_slice(PublicKey::from(&classical).as_bytes());
    let mut hello = iv.to_vec();
    hello.extend(relay);
    hello.extend(handshake.seal(&((CLIENT_SHARE + TAG) as u16).to_be_bytes(), &[])?);
    hello.extend(handshake.seal(&client_share, &[])?);
    write_padding(&mut hello, &mut handshake)?;
    io.write_all(&hello).await?;
    io.flush().await?;

    let reply = read_bytes(&mut io, SERVER_SHARE + TAG).await?;
    let server_share = handshake
        .aead
        .decrypt(&LAST_NONCE, &[], &reply)
        .map_err(|_| invalid())?;
    let (ciphertext, peer) = server_share.split_at(1088);
    let united = combine(
        &kem.decapsulate(ciphertext).map_err(|_| invalid())?,
        &x25519_shared(&classical, peer)?,
        &handshake_secret,
    );
    let send = Cipher::new(&client_share, united.as_slice(), algorithm)?;
    let mut receive = Cipher::new(&server_share, united.as_slice(), algorithm)?;
    receive.open(&read_bytes(&mut io, 16 + TAG).await?, &[])?;
    read_padding(&mut io, &mut receive).await?;
    Ok(EncryptedStream::new(io, send, receive))
}

/// Authenticate a native 1-RTT connection before exposing its VLESS bytes.
///
/// # Errors
/// Returns I/O, framing or authentication errors. Use a listener handshake
/// timeout and reuse one acceptor credential across connections.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    key: &ServerKey,
) -> io::Result<EncryptedStream<S>> {
    let mut iv = [0; 16];
    io.read_exact(&mut iv).await?;
    let handshake_secret = match &key.secret {
        ServerSecret::X25519(secret) => x25519_shared(secret, &read_bytes(&mut io, 32).await?)?,
        ServerSecret::MlKem(secret) => secret
            .decapsulate(&read_bytes(&mut io, 1088).await?)
            .map_err(|_| invalid())?,
    };
    let encrypted_len = read_bytes(&mut io, 2 + TAG).await?;
    let mut algorithm = AeadAlgorithm::Aes256Gcm;
    let mut handshake = Cipher::new(&iv, handshake_secret.expose(), algorithm)?;
    let length = match handshake.open(&encrypted_len, &[]) {
        Ok(length) => length,
        Err(_) => {
            algorithm = AeadAlgorithm::ChaCha20Poly1305;
            handshake = Cipher::new(&iv, handshake_secret.expose(), algorithm)?;
            handshake.open(&encrypted_len, &[])?
        }
    };
    if decode_len(&length)? != CLIENT_SHARE + TAG {
        return Err(invalid());
    }
    let client_share = handshake.open(&read_bytes(&mut io, CLIENT_SHARE + TAG).await?, &[])?;
    let (kem, peer) = client_share.split_at(1184);
    let (ciphertext, kem_shared) = ml_kem_768_encapsulate(kem).map_err(|_| invalid())?;
    let classical = ephemeral()?;
    let united = combine(
        &kem_shared,
        &x25519_shared(&classical, peer)?,
        &handshake_secret,
    );
    let mut server_share = ciphertext.to_vec();
    server_share.extend_from_slice(PublicKey::from(&classical).as_bytes());
    // Validate the entire incoming handshake before consuming replay capacity.
    read_padding(&mut io, &mut handshake).await?;
    key.reserve(&iv, &handshake_secret)?;

    let receive = Cipher::new(&client_share, united.as_slice(), algorithm)?;
    let mut send = Cipher::new(&server_share, united.as_slice(), algorithm)?;
    let mut reply = handshake
        .aead
        .encrypt(&LAST_NONCE, &[], &server_share)
        .map_err(|_| invalid())?;
    let mut ticket = entropy::<16>()?;
    ticket[..2].fill(0);
    reply.extend(send.seal(ticket.as_slice(), &[])?);
    write_padding(&mut reply, &mut send)?;
    io.write_all(&reply).await?;
    io.flush().await?;
    Ok(EncryptedStream::new(io, send, receive))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use tokio::io::duplex;

    fn client_key(public: &[u8]) -> ClientKey {
        parse(Some(&format!(
            "mlkem768x25519plus.native.1rtt.{}",
            URL_SAFE_NO_PAD.encode(public)
        )))
        .unwrap()
        .unwrap()
    }

    async fn relay(seed: &[u8], public: &[u8]) {
        let client_key = client_key(public);
        let server_key = ServerKey::from_seed(seed).unwrap();
        let (client, server) = duplex(211);
        let (client, server) =
            tokio::join!(connect(client, &client_key), accept(server, &server_key));
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        let payload = vec![0x92; 16403];
        tokio::try_join!(
            async {
                client.write_all(&payload).await?;
                client.shutdown().await?;
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await?;
                assert_eq!(reply, b"ack");
                Ok::<(), io::Error>(())
            },
            async {
                let mut received = Vec::new();
                server.read_to_end(&mut received).await?;
                assert_eq!(received, payload);
                server.write_all(b"ack").await?;
                server.shutdown().await
            }
        )
        .unwrap();
    }

    #[tokio::test]
    async fn both_static_key_types_confirm_hybrid_exchange_and_relay_multi_record_streams() {
        let seed = [35; 32];
        let public = PublicKey::from(&StaticSecret::from(seed));
        relay(&seed, public.as_bytes()).await;
        let seed = [39; 64];
        relay(&seed, &MlKem768Key::from_seed(&seed).public_key()).await;
    }

    #[tokio::test]
    async fn wrong_static_key_rejects_before_application_data() {
        let client_key = client_key(PublicKey::from(&StaticSecret::from([41; 32])).as_bytes());
        let server_key = ServerKey::from_seed(&[43; 32]).unwrap();
        let (client, server) = duplex(4096);
        let (client, server) =
            tokio::join!(connect(client, &client_key), accept(server, &server_key));
        assert!(client.is_err());
        assert!(server.is_err());
    }

    #[tokio::test]
    async fn bad_padding_and_malformed_records_are_terminal() {
        let cipher = || Cipher::new(&[2; 16], &[3; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let (mut wire, mut receiver) = duplex(64);
        wire.write_all(&cipher().seal(&15_u16.to_be_bytes(), &[]).unwrap())
            .await
            .unwrap();
        assert_eq!(
            read_padding(&mut receiver, &mut cipher())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        for (frame, kind) in [
            (vec![23, 3, 3, 255, 255], io::ErrorKind::InvalidData),
            (vec![23, 3, 3, 0, 17, 0], io::ErrorKind::UnexpectedEof),
            (
                [&[23, 3, 3, 0, 17][..], &[0; 17]].concat(),
                io::ErrorKind::InvalidData,
            ),
        ] {
            let (mut wire, receiver) = duplex(64);
            wire.write_all(&frame).await.unwrap();
            wire.shutdown().await.unwrap();
            let mut receiver = EncryptedStream::new(receiver, cipher(), cipher());
            assert_eq!(receiver.read_u8().await.unwrap_err().kind(), kind);
            assert_eq!(
                receiver.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
