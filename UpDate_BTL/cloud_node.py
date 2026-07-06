import socket
import json
import threading

from crypto_utils import (
    generate_rsa_keypair,
    decrypt_session_key,
    aes_decrypt,
    calculate_hash,
    verify_signature,
    decode,
    encode
)


class CloudNode:

    # Lưu public key của các node
    node_keys = {}

    # Public key của client
    client_public_key = None

    ########################################################

    def __init__(self, node_id, port):

        self.node_id = node_id
        self.port = port

        self.storage = {}

        self.running = False

        # Sinh RSA
        self.private_key, self.public_key = generate_rsa_keypair()

        CloudNode.node_keys[node_id] = self.public_key

    ########################################################

    def start_server(self):

        self.running = True

        server = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server.bind(
            (
                "localhost",
                self.port
            )
        )

        server.listen(5)

        print(
            f"[NODE {self.node_id}] "
            f"Server started on port {self.port}"
        )

        while self.running:

            try:

                client, addr = server.accept()

                threading.Thread(

                    target=self.handle_client,

                    args=(client,),

                    daemon=True

                ).start()

            except Exception:

                break

        server.close()

    ########################################################

    def handle_client(self, client):

        try:

            # Handshake
            message = client.recv(1024).decode()

            if message == "Hello!":

                response = {

                    "status": "Ready!",

                    "public_key":
                        self.public_key.export_key().decode()

                }

                client.send(
                    json.dumps(response).encode()
                )

                print(
                    f"[NODE {self.node_id}] "
                    "Handshake completed"
                )

            ################################################

            data = client.recv(8192)

            if not data:
                return

            request = json.loads(
                data.decode()
            )

            action = request.get("action")

            if action == "upload":

                self.handle_upload(
                    client,
                    request
                )

            elif action == "download":

                self.handle_download(
                    client,
                    request
                )

        except Exception as e:

            print(
                f"[NODE {self.node_id}] Error: {e}"
            )

        finally:

            client.close()
                ########################################################

    def handle_upload(self, client, request):
        """Xử lý upload"""

        try:

            # Giải mã Session Key
            encrypted_key = decode(request["session_key"])

            session_key = decrypt_session_key(
                encrypted_key,
                self.private_key
            )

            # Lấy dữ liệu
            iv = decode(request["iv"])

            ciphertext = decode(request["cipher"])

            received_hash = request["hash"]

            signature = decode(request["signature"])

            ################################################
            # Kiểm tra Hash
            ################################################

            calculated_hash = calculate_hash(
                iv,
                ciphertext
            )

            if calculated_hash != received_hash:

                client.send(b"NACK_INTEGRITY")

                print(
                    f"[NODE {self.node_id}] Integrity verification failed."
                )

                return

            ################################################
            # Kiểm tra chữ ký số
            ################################################

            if CloudNode.client_public_key is None:

                client.send(b"NACK_SIGNATURE")

                print(
                    f"[NODE {self.node_id}] Client public key missing."
                )

                return

            valid = verify_signature(
                request["filename"],
                request["timestamp"],
                signature,
                CloudNode.client_public_key
            )

            if not valid:

                client.send(b"NACK_SIGNATURE")

                print(
                    f"[NODE {self.node_id}] Signature verification failed."
                )

                return

            ################################################
            # Giải mã dữ liệu
            ################################################

            plaintext = aes_decrypt(
                ciphertext,
                session_key,
                iv
            )

            ################################################
            # Lưu dữ liệu
            ################################################

            filename = request["filename"]

            self.storage[filename] = {

                "data": plaintext,

                "timestamp": request["timestamp"],

                "iv": iv,

                "ciphertext": ciphertext,

                "hash": received_hash,

                "session_key": session_key

            }

            client.send(b"ACK")

            print(
                f"[NODE {self.node_id}] File '{filename}' uploaded successfully"
            )

        except Exception as e:

            client.send(b"NACK_ERROR")

            print(
                f"[NODE {self.node_id}] Upload error: {e}"
            )

    ########################################################

    def handle_download(self, client, request):
        """Xử lý download"""

        try:

            filename = request["filename"]

            if filename not in self.storage:

                client.send(b"NACK_NOT_FOUND")

                return

            file_data = self.storage[filename]

            response = {

                "iv": encode(
                    file_data["iv"]
                ),

                "cipher": encode(
                    file_data["ciphertext"]
                ),

                "hash": file_data["hash"]

            }

            client.send(
                json.dumps(response).encode()
            )

            print(
                f"[NODE {self.node_id}] Sent encrypted file to client"
            )

        except Exception as e:

            client.send(b"NACK_ERROR")

            print(
                f"[NODE {self.node_id}] Download error: {e}"
            )