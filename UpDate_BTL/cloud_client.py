import socket
import json
import threading
from datetime import datetime

from Crypto.PublicKey import RSA

from crypto_utils import (
    generate_session_key,
    aes_encrypt,
    calculate_hash,
    sign_metadata,
    encrypt_session_key,
    encode,
    decode
)

from cloud_node import CloudNode


class CloudClient:

    def __init__(self):

        # Sinh RSA
        self.private_key = RSA.generate(2048)
        self.public_key = self.private_key.publickey()

        # Gửi public key cho Node xác minh chữ ký
        CloudNode.client_public_key = self.public_key

        # Danh sách Node
        self.nodes = [
            {
                "id": 1,
                "host": "localhost",
                "port": 8001
            },
            {
                "id": 2,
                "host": "localhost",
                "port": 8002
            }
        ]

        self.last_session_key = None

        self.create_sample_file()

    ########################################################

    def create_sample_file(self):

        try:

            with open(
                "plan.txt",
                "x",
                encoding="utf-8"
            ) as f:

                f.write(
                    "Dai hoc dai nam university."
                )

        except FileExistsError:
            pass

    ########################################################

    def upload_file(self, filename):

        try:

            with open(filename, "rb") as f:
                file_data = f.read()

            ################################################
            # AES
            ################################################

            session_key = generate_session_key()

            self.last_session_key = session_key

            iv, ciphertext = aes_encrypt(
                file_data,
                session_key
            )

            ################################################
            # SHA512
            ################################################

            file_hash = calculate_hash(
                iv,
                ciphertext
            )

            ################################################
            # Metadata
            ################################################

            timestamp = datetime.now().isoformat()

            signature = sign_metadata(
                filename,
                timestamp,
                self.private_key
            )

            ################################################
            # Upload song song
            ################################################

            results = {}

            threads = []

            for node in self.nodes:

                t = threading.Thread(

                    target=self.upload_to_node,

                    args=(

                        node,

                        filename,

                        session_key,

                        iv,

                        ciphertext,

                        file_hash,

                        signature,

                        timestamp,

                        results

                    )

                )

                t.start()

                threads.append(t)

            for t in threads:
                t.join()

            print("\nUpload result")

            for node_id, result in results.items():

                print(
                    f"Node {node_id}: {result}"
                )

            return all(
                result == "ACK"
                for result in results.values()
            )

        except Exception as e:

            print(
                f"[CLIENT] Upload error: {e}"
            )

            return False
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