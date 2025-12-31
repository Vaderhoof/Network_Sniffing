import keyboard
import numpy as np
from scapy.all import *

_is_running = True
_ip_target  = '211.233.83.85'

def read_i16(bytes, index):
    return int.from_bytes(bytes[index:index+1], signed=True)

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

def exit_loop() :
    print("\"q\" pressed")
    global _is_running
    _is_running = False
    return

if __name__ == "__main__":
   
    # hotkeys
    keyboard.add_hotkey("esc", lambda : exit_loop())

    # plot

    # main loop
    while _is_running:

        # sniffering
        packets = sniff(
            filter  = f"ip and host {_ip_target}",
            store   = True,
            timeout = 1,
            count   = 1

        )
        # parsing
        for pack in packets:
            
            if((pack["IP"].sport == 8000 or pack["IP"].dport == 8000) and pack["TCP"].flags != 0x10):

                # ip print
                #print('* GAME', f"{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")
                print('* GAME', f"{pack['IP'].src} [{pack['IP'].sport}]", " -> ", f"{pack['IP'].dst} [{pack['IP'].dport}]")

                # data section
                payload = bytes(pack["TCP"].payload)
                print_hex(payload)

                # data parsing
                phdr = b'\x13\x00\x00\xee\x03\x00\x00'
                plen = 11
                dlen = 8

                # find all 0x13 part
                index = payload.find(phdr)
                print('')

                while(index != -1):

                    # parsing
                    nod = read_i16(payload, index+7)
                    tot_len = dlen*nod+11
                    header = payload[index : index+plen]
                    for i in range(nod):
                        data = payload[index + plen + dlen*i : index + plen + dlen*(i+1)]

                    # new payload
                    payload = remove_from_array(payload, index, tot_len)

                    # find
                    index = payload.find(phdr)

            # if((pack["IP"].sport == 4011 or pack["IP"].dport == 4011) and pack["TCP"].flags != 0x10):
            #     print("")
            #     print("* CHAT ------------------------------------------")
            #     print(f"{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")

            #     # data section
            #     data = bytes(pack["TCP"].payload)
            #     print('%s\n'%data)

    print("*** EXIT ***")