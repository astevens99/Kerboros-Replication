import socket
from crypto import KeyManager, DES
import time
import base64

from Crypto.Cipher import AES
from msg import assemble2bytes, disassemble2bytes
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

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

    ID_tgs = "CIS3319TGSID"
    IDv = "CIS3319SERVERID"
    IDc =  "CIS3319USERID"

    AD_c = "127.0.0.1:9954"

    BLOCK_SIZE = 16

    #generates key_tgs
    K_tgs = get_random_bytes(BLOCK_SIZE)
    KeyManager().save_key("keytgs.txt", K_tgs)

    #Establish connection with client and Service Provider
    toClient = Server('localhost', 9954)

    while True:

        rec_msg = toClient.recv(1024)
        disem_msg = disassemble2bytes(rec_msg)
        print("#### MSG2 #####\nMessage 2 recieved from Client is:\n", disem_msg)

        #reads key at this point, so that the client has a chance to generate it before the tgs and as start up
        key_c = KeyManager().read_key("keyc.txt")


        #checks to see is message is meant for this TGS and as
        #if(disem_msg[1]!=IDtgs):
        #    print("Recieved message is: ", str(disem_msg[1].decode()))
        #    print("Recieved message is: ", IDtgs)
        #    print("Message not meant for this server")
        #    break

        #Saves data recieved from C
        ID_c = disem_msg[0]

        #Creates ticket to send to c
        time.sleep(1) # sleep for 1 sec to get different time stamps
        TS2 = int(time.time())
        lifetime2 = 60

        K_c_tgs = get_random_bytes(BLOCK_SIZE) ## Generates new session key // K_c_tgs //
        E_k_c_tgs = AES.new(K_c_tgs, AES.MODE_ECB)


        ticket_content = assemble2bytes(K_c_tgs, ID_c, AD_c, ID_tgs, TS2, lifetime2)
        E_tgs = AES.new(K_tgs, AES.MODE_ECB)
        Ticket_tgs = E_tgs.encrypt(pad(ticket_content, BLOCK_SIZE))
        msg2_content = assemble2bytes(K_c_tgs, ID_tgs, TS2, lifetime2, Ticket_tgs)
        E_c_tgs = AES.new(key_c, AES.MODE_ECB)
        msg2 = E_c_tgs.encrypt(pad(msg2_content, BLOCK_SIZE))

        toClient.send(msg2)

        rec_msg3 = toClient.recv(1024)
        disem_msg3 = disassemble2bytes(rec_msg3)
        print("\n##### MSG3 #####\nMessage 3 recieved from Client is: ")
        for x in disem_msg3:
            print("->",x)

        Ticket_tgs_recved1 = disassemble2bytes(rec_msg3)[1]
        Ticket_tgs_dec = E_tgs.decrypt(Ticket_tgs_recved1)
        Ticket_tgs_content = disassemble2bytes(Ticket_tgs_dec)
        TS2_recved = int(Ticket_tgs_content[4].decode())
        lifetime2_recved = int(Ticket_tgs_content[5].decode())
        # check expiration
        current_time = time.time()
        if (current_time - TS2_recved > lifetime2_recved):
            print("\nTicket time expired")
        else:
            print("\nTicket is still valid")


        ##### MSG 4 #####

        #Creates session key for use between Client and Service toServiceProvider
        E_c_v = get_random_bytes(BLOCK_SIZE)
        K_c_v = AES.new(E_c_v, AES.MODE_ECB)

        #creates encrypter for key_v
        key_v = KeyManager().read_key("keyv.txt")
        K_v = AES.new(key_v, AES.MODE_ECB)
        TS4 = int(time.time())
        lifetime4 = 86400

        #Creates ticket for ServiceProvider
        Ticket_v_content = assemble2bytes(E_c_v, IDc, AD_c, IDv, TS4, lifetime4)
        #encrypts ticket
        Ticket_v = K_v.encrypt(pad(Ticket_v_content,BLOCK_SIZE))
        print("Ticket V is: ", Ticket_v)
        msg4_content = assemble2bytes(E_c_v, IDv, lifetime4, Ticket_v)
        msg4 = E_k_c_tgs.encrypt(pad(msg4_content, BLOCK_SIZE))

        toClient.send(msg4)


    Server.close()
