from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
import os

def generate_aes_key():
    return get_random_bytes(32)  # 256-bit key

def encrypt_file_aes(filepath, key):
    # read file
    with open(filepath, 'rb') as f:
        data = f.read()
    
    # aes-gcm gives us encryption + integrity in one go
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    
    return {
        'ciphertext': ciphertext,
        'nonce': cipher.nonce,
        'tag': tag
    }

def decrypt_file_aes(encrypted_data, key):
    cipher = AES.new(key, AES.MODE_GCM, nonce=encrypted_data['nonce'])
    plaintext = cipher.decrypt_and_verify(encrypted_data['ciphertext'], encrypted_data['tag'])
    return plaintext

def generate_ecdsa_keypair():
    private_key = ECC.generate(curve='P-256')
    public_key = private_key.public_key()
    return private_key, public_key

def sign_data(data, private_key):
    h = SHA256.new(data)
    signer = DSS.new(private_key, 'fips-186-3')
    signature = signer.sign(h)
    return signature

def verify_signature(data, signature, public_key):
    h = SHA256.new(data)
    verifier = DSS.new(public_key, 'fips-186-3')
    try:
        verifier.verify(h, signature)
        return True
    except ValueError:
        return False

def hash_file(filepath):
    h = SHA256.new()
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.digest()
