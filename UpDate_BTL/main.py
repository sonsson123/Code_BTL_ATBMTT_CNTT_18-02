import threading
import time

from cloud_node import CloudNode
from cloud_client import CloudClient


def main():

    print("=" * 60)
    print("      CLOUD STORAGE SIMULATION")
    print("=" * 60)

    ####################################################
    # Khởi động 2 Node
    ####################################################

    node1 = CloudNode(1, 8001)
    node2 = CloudNode(2, 8002)

    threading.Thread(
        target=node1.start_server,
        daemon=True
    ).start()

    threading.Thread(
        target=node2.start_server,
        daemon=True
    ).start()

    # Đợi server khởi động
    time.sleep(1)

    ####################################################
    # Khởi tạo Client
    ####################################################

    client = CloudClient()

    ####################################################
    # Upload
    ####################################################

    print("\n========== UPLOAD ==========\n")

    if client.upload_file("plan.txt"):

        print("\n✓ Upload completed successfully.")

    else:

        print("\n✗ Upload failed.")

    ####################################################
    # Download
    ####################################################

    print("\n========== DOWNLOAD ==========\n")

    if client.download_file(
        "plan.txt",
        node_id=1
    ):

        print("\n✓ Download completed successfully.")

    else:

        print("\n✗ Download failed.")

    ####################################################
    # Hiển thị dữ liệu lưu trên các Node
    ####################################################

    print("\n========== STORAGE ==========\n")

    for node in [node1, node2]:

        print(f"Node {node.node_id}")

        if len(node.storage) == 0:

            print("No file")

        else:

            for filename, info in node.storage.items():

                print(f"File : {filename}")

                print(f"Time : {info['timestamp']}")

                print(f"Hash : {info['hash'][:32]}...")

        print("-" * 50)

    print("\nSimulation finished.")


if __name__ == "__main__":
    main()