
from scapy.all      import *
from dataclasses    import dataclass


IP_TARGET = '211.233.83.85' # 본서버

@dataclass
class CMD:
    len     : int
    byte    : bytes

def get_i32(byte, index):
    return int.from_bytes(byte[index:index+4], byteorder='little')

def get_i16(byte, index):
    return int.from_bytes(byte[index:index+2], byteorder='little')

def remove_from_array(bytes, i, l):
    return bytes[0:i] + bytes[i+l:len(bytes)]

def print_hex(data):
    for b in data:
        print('%02x '%b, end='')
    print('')

def print_byte(data):
    for b in data:
        print('%3d '%b, end='')
    print('')

def parsing(pack):

    payload = bytes(pack["TCP"].payload)

    cmds = [] 
    while(len(payload)>0):
        tlen = get_i16(payload, 0)
        if(tlen == 0):
            break
        elif(len(payload) < tlen):
            tlen = len(payload)
            cmds.append(CMD(tlen,payload[0:tlen]))
            break
        cmds.append(CMD(tlen, payload[0:tlen]))
        payload = payload[tlen:len(payload)]
    
    #parsing cmds
    for cmd in cmds:

        #cmd type
        ctype = get_i16(cmd.byte, 2)

        if((pack["IP"].dport == 8000) and pack["TCP"].flags != 0x10):
            if((ctype&0x6200)):
                    with open("jochul.txt", "a+") as data_10:
                        hex_string = ' '.join(f"{b:02x}" for b in cmd.byte)  # 각 바이트를 16진수로 변환하고 공백으로 연결
                        data_10.write(f"{hex_string}\n")

def main():
    while():
        parsing