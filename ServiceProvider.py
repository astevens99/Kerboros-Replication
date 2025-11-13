import socket
from crypto import KeyManager, DES
import time
import base64

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes
from msg import assemble2bytes, disassemble2bytes

class Server:
    def __init__(self, addr, port, buffer_size=1024):
        self.addr = addr
        self.port = port
        self.buffer_size = buffer_size

        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.bind((self.addr, self.port))
        self.s.listen(1)
        self.conn, self.addr = self.s.accept()

    def send(self, msg_bytes: bytes):
        self.conn.send(msg_bytes)

    def recv(self, buffer_size=None) -> bytes:
        if buffer_size is None:
            buffer_size = self.buffer_size
        msg_bytes = self.conn.recv(buffer_size)

        return msg_bytes

    def close(self):
        self.conn.close()


if __name__ == '__main__':

    IDv = "CIS3319SERVERID"
    IDc = "CIS3319USERID"
    IDtgs = "CIS3319TGSID"

    BLOCK_SIZE = 16

    #Generates and saves Key_v
    K_v = get_random_bytes(BLOCK_SIZE)
    E_v = AES.new(K_v, AES.MODE_ECB)
    KeyManager().save_key("keyv.txt", K_v)

    #gets key for keytgs


    #Establish connection with client and TGS
    toClient = Server('localhost', 9119)
    while True:
        msg5_recv=toClient.recv(1024)
        key_tgs = KeyManager().read_key("keytgs.txt")

        msg5_disem = disassemble2bytes(msg5_recv)
        print("##### MSG5 #####\nmsg5 recieved is: ", msg5_disem)
        Ticket_v_enc = msg5_disem[0]

        ticket_v_dec = E_v.decrypt(Ticket_v_enc)

        ticket_v_disem = disassemble2bytes(ticket_v_dec)

        K_c_v = ticket_v_disem[0]
        authenticator_c2_msg = msg5_disem[1]
        E_c_v = AES.new(K_c_v, AES.MODE_ECB)
        auth_c2_contents = E_c_v.decrypt(authenticator_c2_msg)
        auth_c2_disem = disassemble2bytes(auth_c2_contents)
        TS4_recved= int(ticket_v_disem[4].decode())
        TS5_recv = auth_c2_disem[2]
        print("TS5 recieved is: ", TS5_recv)
        lifetime4_recved = int(ticket_v_disem[5].decode())

        current_time = time.time()
        if (current_time - TS4_recved > lifetime4_recved):
            print("\nTicket_v time expired")
        else:
            print("\nTicket_v is still valid")

        TS5_send = assemble2bytes(TS5_recv)

        msg6 = E_c_v.encrypt(pad(TS5_send, BLOCK_SIZE))

        toClient.send(msg6)









    client.close()
