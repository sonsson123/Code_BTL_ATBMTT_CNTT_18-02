import base64
import hashlib

from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA512
from Crypto.Signature import pkcs1_15


###########################################################
# AES
###########################################################

def generate_session_key():
    """Sinh khóa AES-256"""
    return get_random_bytes(32)


def generate_iv():
    """Sinh IV 16 byte"""
    return get_random_bytes(16)


def aes_encrypt(data, session_key):
    """
    Mã hóa dữ liệu bằng AES-CBC

    Trả về:
        iv
        ciphertext
    """

    iv = generate_iv()

    cipher = AES.new(
        session_key,
        AES.MODE_CBC,
        iv
    )

    ciphertext = cipher.encrypt(
        pad(data, AES.block_size)
    )

    return iv, ciphertext


def aes_decrypt(ciphertext, session_key, iv):
    """
    Giải mã AES-CBC
    """

    cipher = AES.new(
        session_key,
        AES.MODE_CBC,
        iv
    )

    plaintext = unpad(
        cipher.decrypt(ciphertext),
        AES.block_size
    )

    return plaintext


###########################################################
# HASH
###########################################################

def calculate_hash(iv, ciphertext):
    """
    SHA-512
    """

    return hashlib.sha512(
        iv + ciphertext
    ).hexdigest()


###########################################################
# RSA
###########################################################

def generate_rsa_keypair(bits=2048):
    """
    Sinh cặp khóa RSA
    """

    rsa_key = RSA.generate(bits)

    return rsa_key, rsa_key.publickey()


def encrypt_session_key(session_key, public_key):
    """
    Mã hóa Session Key bằng RSA OAEP
    """

    cipher = PKCS1_OAEP.new(public_key)

    return cipher.encrypt(session_key)


def decrypt_session_key(encrypted_key, private_key):
    """
    Giải mã Session Key
    """

    cipher = PKCS1_OAEP.new(private_key)

    return cipher.decrypt(encrypted_key)


###########################################################
# DIGITAL SIGNATURE
###########################################################

def sign_metadata(filename, timestamp, private_key):
    """
    Ký metadata
    """

    metadata = f"{filename}|{timestamp}"

    digest = SHA512.new(
        metadata.encode()
    )

    signature = pkcs1_15.new(
        private_key
    ).sign(digest)

    return signature


def verify_signature(
    filename,
    timestamp,
    signature,
    public_key
):
    """
    Xác minh chữ ký số
    """

    metadata = f"{filename}|{timestamp}"

    digest = SHA512.new(
        metadata.encode()
    )

    try:

        pkcs1_15.new(
            public_key
        ).verify(
            digest,
            signature
        )

        return True

    except Exception:

        return False


###########################################################
# BASE64
###########################################################

def encode(data):
    """
    bytes -> string
    """

    return base64.b64encode(data).decode()


def decode(data):
    """
    string -> bytes
    """

    return base64.b64decode(data)
    ########################################################
    # Upload tới một Node
    ########################################################

    def upload_to_node(
        self,
        node,
        filename,
        session_key,
        iv,
        ciphertext,
        file_hash,
        signature,
        timestamp,
        results
    ):

        sock = None

        try:

            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            )

            sock.connect(
                (
                    node["host"],
                    node["port"]
                )
            )

            ################################################
            # Handshake
            ################################################

            sock.send(b"Hello!")

            response = json.loads(
                sock.recv(1024).decode()
            )

            if response["status"] != "Ready!":

                results[node["id"]] = "NACK_HANDSHAKE"

                return

            ################################################
            # Public Key của Node
            ################################################

            node_public_key = RSA.import_key(
                response["public_key"].encode()
            )

            encrypted_key = encrypt_session_key(
                session_key,
                node_public_key
            )

            ################################################
            # Gửi dữ liệu
            ################################################

            request = {

                "action": "upload",

                "filename": filename,

                "session_key": encode(encrypted_key),

                "iv": encode(iv),

                "cipher": encode(ciphertext),

                "hash": file_hash,

                "signature": encode(signature),

                "timestamp": timestamp

            }

            sock.send(
                json.dumps(request).encode()
            )

            ack = sock.recv(1024).decode()

            results[node["id"]] = ack

        except Exception as e:

            results[node["id"]] = f"ERROR: {e}"

        finally:

            if sock:
                sock.close()

    ########################################################
    # Download
    ########################################################

    def download_file(
        self,
        filename,
        node_id=1
    ):

        sock = None

        try:

            node = next(
                n for n in self.nodes
                if n["id"] == node_id
            )

            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            )

            sock.connect(
                (
                    node["host"],
                    node["port"]
                )
            )

            ################################################
            # Handshake
            ################################################

            sock.send(b"Hello!")

            response = json.loads(
                sock.recv(1024).decode()
            )

            if response["status"] != "Ready!":

                print("[CLIENT] Handshake failed")

                return False

            ################################################

            request = {

                "action": "download",

                "filename": filename

            }

            sock.send(
                json.dumps(request).encode()
            )

            data = sock.recv(8192)

            if data.startswith(b"NACK"):

                print(data.decode())

                return False

            ################################################

            response = json.loads(
                data.decode()
            )

            iv = decode(response["iv"])

            ciphertext = decode(
                response["cipher"]
            )

            received_hash = response["hash"]

            ################################################
            # Kiểm tra Hash
            ################################################

            calculated_hash = calculate_hash(
                iv,
                ciphertext
            )

            if calculated_hash != received_hash:

                print(
                    "[CLIENT] Integrity verification failed!"
                )

                return False

            ################################################
            # Giải mã
            ################################################

            from crypto_utils import aes_decrypt

            plaintext = aes_decrypt(
                ciphertext,
                self.last_session_key,
                iv
            )

            ################################################
            # Lưu file
            ################################################

            with open(
                "plan_decrypted.txt",
                "wb"
            ) as f:

                f.write(plaintext)

            print("\n[CLIENT] Download success!")

            print(
                "[CLIENT] Integrity verified."
            )

            print("\n===== FILE CONTENT =====")

            try:

                print(
                    plaintext.decode("utf-8")
                )

            except UnicodeDecodeError:

                print(plaintext)

            print("========================\n")

            return True

        except Exception as e:

            print(
                f"[CLIENT] Download error: {e}"
            )

            return False

        finally:

            if sock:
                sock.close()