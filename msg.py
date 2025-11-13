#need to recreate all encryptors on server/client/tgs

import time
import base64

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

def assemble2bytes(*args) -> bytes:
    if len(args) == 0:
        return b""

    buffer = b""
    #returned bytes will not have spaces
    #loops through args passed
    for arg in args:
        if isinstance(arg, str):
            elem = base64.encodebytes(arg.encode())
        elif isinstance(arg, bytes):
            elem = base64.encodebytes(arg)
        else:
            elem = base64.encodebytes(str(arg).encode())
        #adds each element to buffer with space since there are no spaces in base64
        buffer += elem + b" "

    buffer = buffer[:-1]
    return buffer

def disassemble2bytes(buffer: bytes) -> 'list[bytes]':
    elems = buffer.split(b" ")
    elems = [ base64.decodebytes(elem) for elem in elems ]

    return elems

# others
BLOCK_SIZE = 16
AD_c = get_random_bytes(BLOCK_SIZE)


# IDs
ID_c = "CIS3319USERID".encode()
ID_v = "CIS3319SERVERID".encode()
ID_tgs = "CIS3319TGSID".encode()

# Keys
K_c = get_random_bytes(BLOCK_SIZE)
K_tgs = get_random_bytes(BLOCK_SIZE)
K_c_tgs = get_random_bytes(BLOCK_SIZE)


# compose msg1, C -> AS
TS1 = int(time.time())
#print("TS1: ", TS1)
msg1 = assemble2bytes(ID_c, ID_tgs, TS1)


# compose msg2, AS -> C
# ticket first
time.sleep(1) # sleep for 1 sec to get different time stamps
TS2 = int(time.time())

lifetime2 = 60
ticket_content = assemble2bytes(K_c_tgs, ID_c, AD_c, ID_tgs, TS2, lifetime2)
E_tgs = AES.new(K_tgs, AES.MODE_ECB)
Ticket_tgs = E_tgs.encrypt(pad(ticket_content, BLOCK_SIZE))

# msg2
msg2_content = assemble2bytes(K_c_tgs, ID_tgs, TS2, lifetime2, Ticket_tgs)
E_c_tgs = AES.new(K_c, AES.MODE_ECB)
msg2 = E_c_tgs.encrypt(pad(msg2_content, BLOCK_SIZE))

# compose msg3, C -> TGS
# decrypt msg2 to get ticket first
msg2_dec = E_c_tgs.decrypt(msg2)
Ticket_tgs_recved = disassemble2bytes(msg2_dec)[4]
Ticket_tgs_dec = E_tgs.decrypt(Ticket_tgs_recved)

# Authenticator first
time.sleep(1) # sleep for 1 sec to get different time stamps
TS3 = int(time.time())
authenticator_content = assemble2bytes(ID_c, AD_c, TS3)
Authenticator_c = E_c_tgs.encrypt(pad(authenticator_content, BLOCK_SIZE))
msg3 = assemble2bytes(ID_v, Ticket_tgs_recved, Authenticator_c)

# before composing msg 4, check ticket lifetime
Ticket_tgs_recved1 = disassemble2bytes(msg3)[1]
Ticket_tgs_dec = E_tgs.decrypt(Ticket_tgs_recved1)
Ticket_tgs_content = disassemble2bytes(Ticket_tgs_dec)
TS2_recved = int(Ticket_tgs_content[4].decode())
lifetime2_recved = int(Ticket_tgs_content[5].decode())
# check expiration
current_time = time.time()
