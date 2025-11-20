use p256::NistP256;
use pgp::crypto::ecdsa;
use pgp::ser::Serialize;
use pgp::types::{DsaPublicParams, PlainSecretParams, PublicParams, RsaPublicParams};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use ssh_key::private::Ed25519Keypair;
use ssh_key::sec1::EncodedPoint;
use ssh_key::{Mpint, private::RsaKeypair};
use std::path::Path;

// TODO: get password from user input securely
fn get_password() -> zeroize::Zeroizing<Vec<u8>> {
    return "correct horse battery staple stable"
        .to_string()
        .into_bytes()
        .into();
}

fn handle_ed25519(pgp_secret_key: pgp::crypto::ed25519::SecretKey, comment: &str, key_name: &str) {
    let priv_key_bytes = pgp_secret_key.as_bytes();

    // Use the above to create a keypair that the ssh_key crate will accept
    let keypair = Ed25519Keypair::from_seed(&priv_key_bytes);

    // Get Keys out of Keypair
    let private_key = ssh_key::private::PrivateKey::new(keypair.clone().into(), comment).unwrap();
    let public_key = ssh_key::public::PublicKey::new(keypair.public.into(), comment);

    // Write to file
    let _priv_file = std::fs::write(
        format!("{key_name}_ed25519"),
        private_key.to_openssh(Default::default()).unwrap(),
    );
    let _pub_file = std::fs::write(
        format!("{key_name}_ed25519.pub"),
        public_key.to_openssh().unwrap(),
    );
}

fn handle_rsa(
    pgp_public_key: rsa::RsaPublicKey,
    pgp_secret_key: pgp::crypto::rsa::SecretKey,
    comment: &str,
    key_name: &str,
) {
    // get RSA variables out of PGP secret key
    // not in the docs, but these are big endian
    // also, u is the CRLT coefficient
    let (d, p, q, u) = pgp_secret_key.to_bytes();

    // Use the above to create a keypair that the ssh_key crate will accept
    let keypair = RsaKeypair {
        private: ssh_key::private::RsaPrivateKey {
            d: Mpint::from_bytes(&d).unwrap(),
            iqmp: Mpint::from_bytes(&u).unwrap(),
            p: Mpint::from_bytes(&p).unwrap(),
            q: Mpint::from_bytes(&q).unwrap(),
        },
        public: ssh_key::public::RsaPublicKey {
            e: Mpint::from_bytes(&pgp_public_key.e().to_bytes_be()).unwrap(),
            n: Mpint::from_bytes(&pgp_public_key.n().to_bytes_be()).unwrap(),
        },
    };

    // Get Keys out of Keypair
    let private_key = ssh_key::private::PrivateKey::new(keypair.clone().into(), comment).unwrap();
    let public_key = ssh_key::public::PublicKey::new(keypair.public.into(), comment);

    // Write to file
    let _priv_file = std::fs::write(
        format!("{key_name}_rsa"),
        private_key.to_openssh(Default::default()).unwrap(),
    );
    let _pub_file = std::fs::write(
        format!("{key_name}_rsa.pub"),
        public_key.to_openssh().unwrap(),
    );
}

fn handle_dsa(
    pgp_public_key: &dsa::VerifyingKey,
    pgp_secret_key: pgp::crypto::dsa::SecretKey,
    comment: &str,
    key_name: &str,
) {
    todo!("Deadass I'm not even sure how to instatiate the private key struct here");
    let pgp_dsa_components = pgp_public_key.components();

    /*let keypair = ssh_key::private::DsaKeypair{
        public:  ssh_key::public::DsaPublicKey {
            p: Mpint::from_bytes(&pgp_dsa_components.p().to_bytes_be()).unwrap(),
            q: Mpint::from_bytes(&pgp_dsa_components.q().to_bytes_be()).unwrap(),
            g: Mpint::from_bytes(&pgp_dsa_components.g().to_bytes_be()).unwrap(),
            y: Mpint::from_bytes(&pgp_public_key.y().to_bytes_be()).unwrap()
        },

        private: ssh_key::private::DsaPrivateKey {
        },
    }

    // Write to file
    let _priv_file = std::fs::write(
        format!("{key_name}_ed25519"),
        private_key.to_openssh(Default::default()).unwrap(),
    );
    let _pub_file = std::fs::write(
        format!("{key_name}_ed25519.pub"),
        public_key.to_openssh().unwrap(),
    );*/
}
fn export_keys(
    _pub_params: &pgp::types::PublicParams,
    sec_params: &PlainSecretParams,
) -> Result<(), pgp::errors::Error> {
    let comment = "TODO_ADD_COMMENT_SUPPORT";
    let key_name = "TODO_ADD_KEY_NAME_SUPPORT";
    match sec_params {
        PlainSecretParams::RSA(pgp_secret_key) => {
            let pgp_public_params = match _pub_params {
                PublicParams::RSA(public_key) => public_key.key.clone(),
                _ => {
                    panic!("Mismatched public and secret key types");
                }
            };
            handle_rsa(
                pgp_public_params.clone(),
                pgp_secret_key.clone(),
                comment,
                key_name,
            );
        }
        PlainSecretParams::Ed25519(secret_key) => {
            handle_ed25519(secret_key.clone(), comment, key_name);
        }
        PlainSecretParams::Ed25519Legacy(secret_key) => {
            handle_ed25519(secret_key.clone(), comment, key_name);
        }
        PlainSecretParams::DSA(secret_key) => {
            let pgp_public_key = match _pub_params {
                PublicParams::DSA(public_key) => public_key.key.clone(),
                _ => {
                    panic!("Mismatched public and secret key types");
                }
            };
            handle_dsa(&pgp_public_key, secret_key.clone(), comment, key_name);
        }
        PlainSecretParams::ECDSA(secret_key_type) => {
            todo!("ECDSA key handling not implemented yet (I can't be arsed)");
        }
        _ => {
            panic!("Unsupported key type {:?}", sec_params);
        }
    };
    Ok(())
}


use pgp::{self, composed::Deserializable, types::Password};
fn main() {
    // TODO: get filename from command line arguments
    let path = Path::new("../argentumcation_priv.asc");
    let pw = Password::Dynamic(Box::new(get_password));
    let secret_key = pgp::composed::SignedSecretKey::from_armor_file(path).unwrap();
    let _ = secret_key
        .0
        .primary_key
        .unlock(&pw, export_keys)
        .unwrap()
        .unwrap();
}
