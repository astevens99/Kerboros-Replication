import socket
from crypto import KeyManager, DES
import time
import base64

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes
from msg import assemble2bytes, disassemble2bytes
import base64

class Client:
    def __init__(self, addr, port, buffer_size=1024):
        self.addr = addr
        self.port = port
        self.buffer_size = buffer_size

        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((self.addr, self.port))

    def send(self, msg_bytes: bytes):
        self.s.send(msg_bytes)

    def recv(self, buffer_size=None) -> bytes:
        if buffer_size is None:
            buffer_size = self.buffer_size
        msg_bytes = self.s.recv(self.buffer_size)

        return msg_bytes

    def close(self):
        self.s.close()




if __name__ == '__main__':

    IDc =  "CIS3319USERID"
    IDtgs = "CIS3319TGSID"
    IDv = "CIS3319SERVERID"

    AD_c = "127.0.0.1:9954"

    BLOCK_SIZE = 16

    #Generates and Saves Key_c
    K_c = get_random_bytes(BLOCK_SIZE)
    KeyManager().save_key("keyc.txt",K_c)

    #Establish connection with client and TGS
    toTGSandAS = Client('localhost', 9954)
    toServiceProvider = Client('localhost', 9119)


    while True:
        msg = input('> ')
        if msg == 'exit':
            break

        #assemble and send msg1
        TS1 = int(time.time())
        msg1 = assemble2bytes(IDc, IDtgs, TS1)

        #sends message 1 to the TGSandAS
        toTGSandAS.send(msg1)

        ##### MSG2 #########
        #recieves the msg2 from the TGSandAS
        msg2_rec = toTGSandAS.recv(1024)
        #Creates encrypter, decrypts and prints message
        c_tgs = AES.new(K_c, AES.MODE_ECB)
        msg2_dec = c_tgs.decrypt(msg2_rec)
        msg2_disem = disassemble2bytes(msg2_dec)
        print("##### MSG1 #####\nMessage recieved is")
        for x in msg2_disem:
            print("->",x)
        #Extracts the ticket from the message
        Ticket_tgs_recved = disassemble2bytes(msg2_dec)[4]
        #Extracts the new session key from the message
        K_c_tgs = disassemble2bytes(msg2_dec)[0]
        E_k_c_tgs = AES.new(K_c_tgs, AES.MODE_ECB)
        print("\nEncrypted Ticket recieved from TGS\n", Ticket_tgs_recved)

        ##### MSG3 #####
        time.sleep(1)
        TS3 = int(time.time())
        authenticator_content = assemble2bytes(IDc, AD_c, TS3)
        Authenticator_c = E_k_c_tgs.encrypt(pad(authenticator_content, BLOCK_SIZE))
        msg3 = assemble2bytes(IDv, Ticket_tgs_recved, Authenticator_c)

        toTGSandAS.send(msg3)

        #### MSG4 #####
        msg4_recv = toTGSandAS.recv(1024)
        msg4_dec = E_k_c_tgs.decrypt(msg4_recv)
        msg4_disem = disassemble2bytes(msg4_dec)
        print("\n\n##### MSG4 #####\nMessage 4 is: ")
        for x in msg4_disem:
            print("->",x)

        Ticket_v = disassemble2bytes(msg4_dec)[3]
        K_c_v = disassemble2bytes(msg4_dec)[0]
        E_c_v = AES.new(K_c_v, AES.MODE_ECB)

        print("\nTicket_v is: ", Ticket_v)

        ##### MSG5 #####
        TS5 = int(time.time())
        authenticator_c2_content = assemble2bytes(IDc, AD_c, TS5)
        authenticator_c2 = E_c_v.encrypt(pad(authenticator_c2_content, BLOCK_SIZE))
        msg5 = assemble2bytes(Ticket_v, authenticator_c2)

        toServiceProvider.send(msg5)

        #MSG6
        msg6_recv=toServiceProvider.recv(1024)

        msg6_dec = E_c_v.decrypt(msg6_recv)
        print("message 6 dec is: ", msg6_dec)
        msg6_disem = disassemble2bytes(msg6_dec)
        print("msg6 disem is: ", msg6_disem)
        print("\n\n##### MSG6 #####\nMessage 6 is: ", int(msg6_disem[0].decode())+1)






        # TODO: your code here

    client.close()
