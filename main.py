import os
import json
import base64
from paillier import PaillierKeypair, encrypt, decrypt
from crypto_utils import (
    generate_aes_key, encrypt_file_aes, decrypt_file_aes,
    generate_ecdsa_keypair, sign_data, verify_signature
)

# store users globally for demo
users = {}

def create_user(name):
    print(f"\n[{name}] generating keys...")
    
    paillier = PaillierKeypair(bits=512)
    ecdsa_priv, ecdsa_pub = generate_ecdsa_keypair()
    
    users[name] = {
        'paillier': paillier,
        'paillier_pub': paillier.get_public_key(),
        'paillier_priv': paillier.get_private_key(),
        'ecdsa_priv': ecdsa_priv,
        'ecdsa_pub': ecdsa_pub
    }
    
    print(f"[{name}] keys ready")


def encrypt_file(filepath, sender_name, receiver_name):
    sender = users[sender_name]
    receiver = users[receiver_name]
    
    print(f"\n[{sender_name}] encrypting {filepath} for {receiver_name}")
    
    # generate fresh aes key
    aes_key = generate_aes_key()
    
    # encrypt file with aes
    encrypted = encrypt_file_aes(filepath, aes_key)
    print(f"[{sender_name}] file encrypted with AES-GCM")
    
    # encrypt aes key with receiver's paillier
    aes_key_int = int.from_bytes(aes_key, 'big')
    encrypted_aes_key = encrypt(aes_key_int, receiver['paillier_pub'])
    print(f"[{sender_name}] AES key encrypted with Paillier")
    
    # sign the ciphertext
    signature = sign_data(encrypted['ciphertext'], sender['ecdsa_priv'])
    print(f"[{sender_name}] signed with ECDSA")
    
    # bundle everything
    bundle = {
        'ciphertext': base64.b64encode(encrypted['ciphertext']).decode(),
        'nonce': base64.b64encode(encrypted['nonce']).decode(),
        'tag': base64.b64encode(encrypted['tag']).decode(),
        'encrypted_key': str(encrypted_aes_key),
        'signature': base64.b64encode(signature).decode(),
        'sender': sender_name,
        'receiver': receiver_name
    }
    
    # save bundle
    bundle_file = f"encrypted_{os.path.basename(filepath)}.json"
    with open(bundle_file, 'w') as f:
        json.dump(bundle, f, indent=2)
    
    print(f"[{sender_name}] saved to {bundle_file}")
    return bundle_file


def decrypt_file(bundle_file, output_path):
    with open(bundle_file, 'r') as f:
        bundle = json.load(f)
    
    receiver_name = bundle['receiver']
    sender_name = bundle['sender']
    receiver = users[receiver_name]
    sender = users[sender_name]
    
    print(f"\n[{receiver_name}] decrypting file from {sender_name}")
    
    # verify signature
    ciphertext = base64.b64decode(bundle['ciphertext'])
    signature = base64.b64decode(bundle['signature'])
    
    if not verify_signature(ciphertext, signature, sender['ecdsa_pub']):
        print("ERROR: signature verification failed!")
        return False
    print(f"[{receiver_name}] signature verified")
    
    # decrypt aes key with paillier
    encrypted_aes_key = int(bundle['encrypted_key'])
    aes_key_int = decrypt(encrypted_aes_key, receiver['paillier_pub'], receiver['paillier_priv'])
    aes_key = aes_key_int.to_bytes(32, 'big')
    print(f"[{receiver_name}] AES key decrypted with Paillier")
    
    # decrypt file
    encrypted_data = {
        'ciphertext': ciphertext,
        'nonce': base64.b64decode(bundle['nonce']),
        'tag': base64.b64decode(bundle['tag'])
    }
    plaintext = decrypt_file_aes(encrypted_data, aes_key)
    print(f"[{receiver_name}] file decrypted with AES-GCM")
    
    # save decrypted file
    with open(output_path, 'wb') as f:
        f.write(plaintext)
    
    print(f"[{receiver_name}] saved to {output_path}")
    return True


def show_menu():
    print("\n" + "="*50)
    print("SECURE FILE BACKUP SYSTEM")
    print("="*50)
    print("1. Create new user")
    print("2. Encrypt file")
    print("3. Decrypt file")
    print("4. List users")
    print("5. Exit")
    print("="*50)


def main():
    print("Welcome to Secure File Backup System")
    print("Uses: Paillier + AES-GCM + ECDSA")
    
    while True:
        show_menu()
        choice = input("Enter choice (1-5): ").strip()
        
        if choice == '1':
            name = input("Enter username: ").strip()
            if name in users:
                print(f"User {name} already exists")
            else:
                create_user(name)
        
        elif choice == '2':
            if len(users) < 2:
                print("Need at least 2 users. Create more users first.")
                continue
            
            print(f"Available users: {', '.join(users.keys())}")
            sender = input("Sender username: ").strip()
            receiver = input("Receiver username: ").strip()
            
            if sender not in users or receiver not in users:
                print("Invalid username")
                continue
            if sender == receiver:
                print("Sender and receiver must be different")
                continue
            
            filepath = input("File to encrypt: ").strip()
            if not os.path.exists(filepath):
                print("File not found")
                continue
            
            encrypt_file(filepath, sender, receiver)
        
        elif choice == '3':
            bundle_file = input("Encrypted bundle file (.json): ").strip()
            if not os.path.exists(bundle_file):
                print("File not found")
                continue
            
            output_path = input("Save decrypted file as: ").strip()
            decrypt_file(bundle_file, output_path)
        
        elif choice == '4':
            if not users:
                print("No users created yet")
            else:
                print(f"Users: {', '.join(users.keys())}")
        
        elif choice == '5':
            print("Goodbye!")
            break
        
        else:
            print("Invalid choice")


if __name__ == "__main__":
    main()
