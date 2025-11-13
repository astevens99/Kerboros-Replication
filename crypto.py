import time
from copy import deepcopy
import random
from typing import Iterable
from bitstring import BitArray
from collections import deque

class KeyManager:
    @staticmethod
    def read_key(key_file: str) -> bytes:
        with open(key_file, 'rb') as f:
            return f.read()

    @staticmethod
    def save_key(key_file: str, key: bytes):
        with open(key_file, 'wb') as f:
            f.write(key)

    def __init__(self, seed=None):
        self.random = random.Random(seed)

    def generate_key(self, key_len=64) -> bytes:
        """"
        Generate a random key of length key_len (bit length).
        return: random bytes of length (key_len // 8)
        """
        rand_bits = []

        #create array of random BITs
        #look into secret library
        while(len(rand_bits)!=64):
            for x in range(0,64):
                rand_bits.append(random.randint(0,1))
        x = bit2hex(rand_bits)
        rand_bytes = x.encode('utf-8')

        self.save_key("key.txt", rand_bytes)

        #turn bits to bytes

        return rand_bytes


def bitize(byts: bytes) -> 'list[int]':
    ## DONE #######
    """
    bitize bytes
    """
    bits = []
    # TODO: your code here
    # turn bytes into a list of 0/1 in a list
    # look into the bitstring library and use the bin()

    #turns bytes to int ValueError
    int_val = int.from_bytes(byts, "big")
    #turns int into binary
    binchar = str(format(int_val,"b"))
    #adds each individual bit to the list
    for x in range(len(binchar)):
        bits.append(int(binchar[x]))

    # padding to ensure every bit list is divisible by 8
    # if the bytes passed through began with a lower number,
    # the zeros at the beginning would be dropped
    padding = len(bits)%8
    if(padding!=0):
        for x in range((8-padding)):
            bits.insert(0,0)
    return bits


def debitize(bits: Iterable[int]) -> bytes:
    #### DONE #####
    """
    debbitize a list of bits
    """
    byts = []
    #error catching

    if len(bits) % 8 != 0:
        raise ValueError('bits length is not a multiple of 8')

    byt = ""
    #loop through bits
    for bit in bits:
        #add bits individually to string
        byt += str(bit)
        #when string length is 8, turn into byte
        #and reset the string
        if len(byt) == 8:
            byts += [int(byt, 2)]
            byt = ""

    return bytes(byts)

def shiftLeft(list: Iterable[int], length: int):
    #list.pop(0) will shift the bits over once
    #loop that line as many times as its passed through the function
        for i in range(0,length):
            list.append(list.pop(0))

def bit2hex(bits: Iterable[int]) -> str:
    """
    convert bits to hex string
    """
    return debitize(bits).hex()

def hex2bit(hex_str: str) -> list:
    """
    convert hex string to bits
    """
    return bitize(bytes.fromhex(hex_str))

def permute(raw_seq: Iterable, table: Iterable[int]) -> list:
    ##DONE
    """
    permute bits with a table
    """
    permuted = []
    #replace bit in the raw input stream with the corresponding bit in them
    #p-table
    for bit in table:
        permuted.append(raw_seq[bit])

    return permuted

def xor(bits1: Iterable[int], bits2: Iterable[int]) -> 'list[int]':
    ###### DONE ##########
    """
    xor two bits
    """
    xored = []

    #loop through and compare each bit
    for x in range(len(bits1)):
        if(bits1[x]==bits2[x]):
            xored.append(0)
        else:
            xored.append(1)
    return xored

class DES:

    # initial permutation
    IP = [
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7,
        56, 48, 40, 32, 24, 16, 8, 0,
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6
    ]

    # final permutation
    FP = [
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25,
        32, 0, 40, 8, 48, 16, 56, 24
    ]

    # parity-bit drop table for key schedule
    KEY_DROP = [
        56, 48, 40, 32, 24, 16, 8, 0,
        57, 49, 41, 33, 25, 17, 9, 1,
        58, 50, 42, 34, 26, 18, 10, 2,
        59, 51, 43, 35, 62, 54, 46, 38,
        30, 22, 14, 6, 61, 53, 45, 37,
        29, 21, 13, 5, 60, 52, 44, 36,
        28, 20, 12, 4, 27, 19, 11, 3
    ]

    BIT_SHIFT = [
        1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1
    ]

    # key compression permutation
    KEY_COMPRESSION = [
        13, 16, 10, 23, 0, 4, 2, 27,
        14, 5, 20, 9, 22, 18, 11, 3,
        25, 7, 15, 6, 26, 19, 12, 1,
        40, 51, 30, 36, 46, 54, 29, 39,
        50, 44, 32, 47, 43, 48, 38, 55,
        33, 52, 45, 41, 49, 35, 28, 31
    ]

    # D box, key expansion permutation
    D_EXPANSION = [
        31, 0, 1, 2, 3, 4,
        3, 4, 5, 6, 7, 8,
        7, 8, 9, 10, 11, 12,
        11, 12, 13, 14, 15, 16,
        15, 16, 17, 18, 19, 20,
        19, 20, 21, 22, 23, 24,
        23, 24, 25, 26, 27, 28,
        27, 28, 29, 30, 31, 0
    ]

    # S boxes
    S1 = [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
    ]

    S2 = [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
    ]

    S3 = [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
    ]

    S4 = [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
    ]

    S5 = [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
    ]

    S6 = [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
    ]

    S7 = [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
    ]

    S8 = [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
    ]

    # S-box substitution
    S = [S1, S2, S3, S4, S5, S6, S7, S8]

    # D box, straight permutation
    D_STRAIGHT = [
        15, 6, 19, 20, 28, 11, 27, 16,
        0, 14, 22, 25, 4, 17, 30, 9,
        1, 7, 23, 13, 31, 26, 2, 8,
        18, 12, 29, 5, 21, 10, 3, 24
    ]

    @staticmethod
    def key_generation(key: 'str') -> 'list[list[int]]':
        """
        raw_key: 64 bits
        return: 16 * (48bits key)
        """
        # stores 16 lists of keys
        list_of_keys = []
        #permutes the key with the key_drop table
        permed_key = permute(key,DES.KEY_DROP)
        #splits the key in half
        left_key = permed_key[:28]
        right_key = permed_key[28:]

        for rounds in range(0,16):

            #shifts bits according to round
            shiftLeft(left_key, DES.BIT_SHIFT[rounds])
            shiftLeft(right_key, DES.BIT_SHIFT[rounds])

            #combines the lists
            concat_list = left_key + right_key

            #runs concatonated list through the compression table
            key_round=permute(concat_list, DES.KEY_COMPRESSION)
            list_of_keys.append(debitize(key_round))

        return list_of_keys

    def s_boxes(input: Iterable[int], box: 'list[list[int]]')->'list[int]':

        bits = []

        #seperate the first and last bits
        row = str(input[0])+str(input[5])

        #seperate the remaining bits
        column = str(input[1])+str(input[2])+str(input[3])+str(input[4])

        # get corresponding value from table
        new_val = box[int(row,2)][int(column,2)]

        #turn int to binary
        new_val_bin = format(new_val,"b")

        #add them one by one to the list
        for x in range(len(new_val_bin)):
            bits.append(int(new_val_bin[x]))

        #padding
        padding = len(new_val_bin)%4
        if(padding!=0):
            for x in range((4-padding)):
                bits.insert(0,0)

        return bits

    @staticmethod
    def f(R: 'list[int]', key: 'list[int]') -> 'list[int]':
        """
        f function
        R: 32 bits
        key: 48 bits
        return: 32 bits
        """

        #expand the key using the expansion block
        permed_input = permute(R, DES.D_EXPANSION)
        #xor with the permuted input with the key
        xored = xor(permed_input, key)

        #run input through the s boxes
        #split up xor'd input into groups of 6
        sb1=DES.s_boxes(xored[0:6], DES.S1)
        sb2=DES.s_boxes(xored[6:12], DES.S2)
        sb3=DES.s_boxes(xored[12:18], DES.S3)
        sb4=DES.s_boxes(xored[18:24], DES.S4)
        sb5=DES.s_boxes(xored[24:30], DES.S5)
        sb6=DES.s_boxes(xored[30:36], DES.S6)
        sb7=DES.s_boxes(xored[36:42], DES.S7)
        sb8=DES.s_boxes(xored[42:48], DES.S8)

        #combine them all together again
        sblock_bits=sb1+sb2+sb3+sb4+sb5+sb6+sb7+sb8

        #pass the bits through the straight table
        final_pass  = permute(sblock_bits, DES.D_STRAIGHT)

        return final_pass

    @staticmethod
    def mixer(L: 'list[int]', R: 'list[int]', sub_key: 'list[int]') -> 'tuple[list[int]]':
        #tips - finish xor and f before you start this
        """
        right_half: 32 bits
        sub_key: 48 bits
        return: 32 bits
        """

        # get f(R,key) to xor L with
        function = DES.f(R,bitize(sub_key))

        L = xor(L,function)
        return (L, R)


    @staticmethod
    def swapper(L: 'list[int]', R: 'list[int]') -> 'tuple[list[int]]':
        """
        A free function for you, LMAO ^O^
        """
        return R, L

    def __init__(self, raw_key: bytes) -> None:
        # for encryption use
        self.keys = DES.key_generation(bitize(raw_key))

        # for decryption use
        self.reverse_keys = deepcopy(self.keys)
        self.reverse_keys.reverse()

    def enc_block(self, block: 'list[int]') -> 'list[int]':
        """
        Encrypt a block of 64 bits (8 bytes).
        block: 64 bits.
        return: 64 bits.
        """
        #runs IP on the block
        IPBlock = permute(block, DES.IP)

        #splits it in half
        L = IPBlock[:32]
        R = IPBlock[32:]

        #loop to mix and swap 16 times
        for i in range(0,16):
            L, R = DES.mixer(L,R, self.keys[i])

            #skips the final swapper
            if(i !=15):
                L, R = DES.swapper(L,R)

        #combines the blocks again
        block = L+R

        #runs the final block
        FPBlock = permute(block, DES.FP)
        # TODO: your code here
        return FPBlock # just a placeholder

    def dec_block(self, block: 'list[int]') -> 'list[int]':
        """
        similar to enc_block
        block: 64 bits
        return: 64 bits
        """
        # runs IP on the block
        IPBlock = permute(block, DES.IP)

        #splits them in half
        L = IPBlock[:32]
        R = IPBlock[32:]

        #loops to mix and swap 16 times
        for rounds in range(0,16):
            #skips the swap on the first round
            if rounds !=0:
                L,R = DES.swapper(L,R)
            L,R = DES.mixer(L,R,self.reverse_keys[rounds])

        #combines the left and right halfs back together
        block = L+R

        # runs FP on the block
        FPBlock = permute(block, DES.FP)
        # TODO: your code here
        return FPBlock

    def encrypt(self, msg_str: str) -> bytes:
        """
        Encrypt the whole message.
        Handle block division here.
        *Inputs are guaranteed to have a length divisible by 8.
        """

        #padding
        len_of_msg = len(msg_str)
        padding = len_of_msg%8
        # look into finding a way to do this w/o the if
        if((padding)!=0):
            for pad in range(8-padding):
                msg_str+= '\0'

        #encode string into bytes, then changed into bits
        bytes_msg=msg_str.encode('utf-8')
        bits_msg = bitize(bytes_msg)

        enc_msg = []

        #breaks up the list into 64 bit chunks
        #list with a list
        bit_list = [bits_msg[i:i + 64] for i in range(0, len(bits_msg), 64)]

        #loops through each inner list within the main list
        for x in range(len(bit_list)):
            #if padding is not needed
            if((len(bit_list[x])%64)==0):
                encr_block=self.enc_block(bit_list[x])
                enc_msg.extend(encr_block)
            else:
                #if padding is needed, add 0's to front of bits
                for y in range((64-(len(bit_list[x])%64))):
                    bit_list[x].insert(0,0)
                encr_block = self.enc_block(bit_list[x])
                enc_msg = enc_msg + encr_block
        #return in byte form
        return debitize(enc_msg)

    def decrypt(self, msg_bytes: bytes) -> str:
        """
        Decrypt the whole message.
        Similar to encrypt.
        """
        decr_msg = []

        bit_msg = bitize(msg_bytes)

        bit_list = [bit_msg[i:i + 64] for i in range(0, len(bit_msg), 64)]

        for x in range(len(bit_list)):
            #if padding is not needed
            if((len(bit_list[x])%64)==0):
                decr_block=self.dec_block(bit_list[x])
                decr_msg.extend(decr_block)
            else:
                #if padding is needed, add 0's to the front of bits
                for y in range((64-(len(bit_list[x])%64))):
                    bit_list[x].insert(0,0)
                decr_block = self.dec_block(bit_list[x])
                decr_msg = decr_msg + decr_block

        byte_msg = debitize(decr_msg)

        str_msg = byte_msg.decode('utf-8', errors='ignore')

        return str_msg
