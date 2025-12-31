import sys
import multiprocessing  as mp
import struct
from scapy.all          import *
from dataclasses        import dataclass
from PyQt5.QtCore       import *
from PyQt5.QtGui        import *
from PyQt5.QtWidgets    import *
from PyQt5              import uic

# FUNCTIONS -------------------------------------------------------------------------------------

def get_f32(byte, index):
    return struct.unpack('<f', byte[index:index+4])#, byteorder='little')

def get_f16(byte, index):
    return struct.unpack('<f', byte[index:index+2])#, byteorder='little')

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

# SNIFFER ---------------------------------------------------------------------------------------
@dataclass
class CoordData:
    id      : int
    x       : int
    y       : int

@dataclass
class Marker:
    is_target   : bool
    name        : str
    coord       : CoordData

@dataclass
class CMD:
    len     : int
    byte    : bytes

@dataclass
class Notice:
    id      : str
    text    : str

@dataclass
class PlayerName:
    id      : int
    name    : str

@dataclass
class PlayerInfo:
    id      : int
    x       : int
    y       : int
    type    : int
    power   : int
    etc     : bytes

@dataclass
class MapInfo:
    id      : int
    x       : int
    y       : int

class Sniffer(QThread):

    # member variables

    IP_TARGET   = '211.233.83.85'
    #IP_TARGET   = '211.233.83.98' # test server
    running     = False

    # # signals

    # coord_change    = pyqtSignal(CoordData)
    # map_change      = pyqtSignal(MapInfo)
    # player_name     = pyqtSignal(PlayerName)
    # player_info     = pyqtSignal(PlayerInfo)

    # fuctions

    def parsing(self, packets):
        for pack in packets:

            # data section
            payload = bytes(pack["TCP"].payload)

            # divide into cmd
            cmds = []
            while(len(payload)>0):
                tlen = get_i16(payload, 0)
                if(tlen == 0):
                    break
                elif(len(payload) < tlen):
                    tlen = len(payload)
                    cmds.append(CMD(tlen, payload[0:tlen]))
                    break
                cmds.append(CMD(tlen, payload[0:tlen]))
                payload = payload[tlen:len(payload)]

            # parsing cmds
            for cmd in cmds:
                
                # cmd type
                ctype = get_i16(cmd.byte, 2)
                
                # SEND TO 4011 SERVER
                if((pack["IP"].dport == 4011) and pack["TCP"].flags != 0x10):

                    if(ctype == 0x0003): # 맵 변경
                        self.map_change.emit(MapInfo(get_i16(cmd.byte, 4), get_i16(cmd.byte, 6), get_i16(cmd.byte, 8)))

                    else: # unknown
                        print(f"\n{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")
                        print_hex(cmd.byte)
                        print(f'* length = {cmd.len}')


                # RECEIVE FROM 4011 SERVER
                if((pack["IP"].sport == 4011) and pack["TCP"].flags != 0x10):

                    if(ctype == 0x0000): # 상단연회
                        continue
                    
                    else: # unknown
                        print(f"\n{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")
                        print_hex(cmd.byte)
                        print(f'* length = {cmd.len}')


                # SEND TO 8000 SERVER
                if((pack["IP"].dport == 8000) and pack["TCP"].flags != 0x10):

                    if(ctype == 0x0001): # 캐릭터 이름
                        print('캐릭터 이름 : %s'%cmd.byte[12:cmd.len].decode('euc-kr'))

                    elif(cmd.len == 20):  # 캐릭터 움직임
                        print('캐릭터 움직임')
                        print_hex(cmd.byte)
                        for b in cmd.byte:
                            x = b^cmd.byte[2]
                            print('%02x '%x, end='')
                        print('')

                    elif((ctype&0x7300) == 0x7300): # ???????
                        print('10으로 시작')
                        print_hex(cmd.byte)
                        for b in cmd.byte:
                            x = b^cmd.byte[2]
                            print('%02x '%x, end='')
                        print('')
                    
                    else: # unknown
                        print(f"\n{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")
                        print_hex(cmd.byte)
                        print(f'* length = {cmd.len}')
                        for b in cmd.byte[3:cmd.len]:
                            x = b^cmd.byte[2]
                            print('%02x '%x, end='')
                        print('')


                # RECEIVE FROM 8000 SERVER
                if((pack["IP"].sport == 8000) and pack["TCP"].flags != 0x10):

                    if(ctype == 0xee00):    # 좌표 변경
                        nod  = get_i16(cmd.byte, 7)
                        for i in range(nod):
                            data = cmd.byte[11+8*i : 11+8*(i+1)]
                            self.coord_change.emit(CoordData(get_i16(data, 0), get_i16(data, 2), get_i16(data, 4)))

                    elif(ctype == 0xfd00):  # 유저 이름
                        try:
                            name = cmd.byte[15:63].decode('euc-kr')
                        except:
                            name = 'unkown'
                        self.player_name.emit(
                            PlayerName(
                                get_i16(cmd.byte, 11),
                                name
                            )
                        )
                    
                    elif(ctype == 0xf800):  # 주변 정보
                        continue

                    elif(ctype == 0xf900):  # 유저 정보
                        self.player_info.emit(
                            PlayerInfo(
                                get_i16(cmd.byte, 7),
                                get_i16(cmd.byte, 9),
                                get_i16(cmd.byte, 11),
                                get_i16(cmd.byte, 13),
                                get_i32(cmd.byte, 15),
                                cmd.byte[19:cmd.len]
                            )
                        )

                    elif(ctype == 0xfa00):  # ??????? from server
                        continue
                        print(
                            '\t\t0xfa00 : ',
                            f'{get_i32(cmd.byte, 7)}'
                        )


                    elif(ctype == 0x1100):  # 게임 날짜
                        continue
                        print('\n날짜 : ',f'{get_i32(cmd.byte, 7)}, ',f'{get_i32(cmd.byte, 11)}, ',f'{get_i32(cmd.byte, 15)}, ',f'{get_i32(cmd.byte, 19)}, ','%04X'%get_i32(cmd.byte, 23))
                    elif(ctype == 0x8200):  # 확성기
                        continue
                    elif(ctype == 0xc200):  # 거대보스 소환
                        continue
                    elif(ctype == 0x1500):  # 혈투의전장 a단계 b위
                        continue
                    elif(ctype == 0x3C00):  # ECHOTEST
                        continue
                    else:                   # unknown
                        print(f"\n{pack["IP"].src} [{pack["IP"].sport}]", " -> ", f"{pack["IP"].dst} [{pack["IP"].dport}]")
                        print_hex(cmd.byte)
                        print(f'* length = {cmd.len}')
                        for b in cmd.byte[3:cmd.len]:
                            x = b^cmd.byte[2]
                            print('%02x '%x, end='')
                        print('')

    def stop(self, x):
        return not self.running

    # thread process

    def run(self):
        sniff(
            filter          = f"ip and host {self.IP_TARGET}",
            prn             = self.parsing,
            stop_filter     = self.stop
        )

# # QT --------------------------------------------------------------------------------------------

UILoaded = uic.loadUiType("sniffer.ui")[0]

class MainWindow(UILoaded, QMainWindow):

    _map_id         = 0
    _marker_my      = Marker(False, '', CoordData(0x0cdc, 0, 0))
    _markers        = []

    def __init__(self):
        super().__init__()

        # sniffer thread
        self.snf = Sniffer()

        # setup UI with .ui file
        self.setupUi(self)

        # signal definitions
        self.btn_start.clicked.connect(self.btn_start_callback)
        self.btn_reset.clicked.connect(self.btn_reset_callback)

        self.snf.coord_change.connect(self.coord_received)
        self.snf.map_change.connect(self.map_changed)
        self.snf.player_info.connect(self.player_info_received)
        self.snf.player_name.connect(self.player_name_received)

    # UI SIGNALS

    def btn_start_callback(self):

        if(not self.snf.running):

            self._markers.clear()
            self.list_marker.clear()

            self.snf.running = True
            self.snf.start()

            print('------------------------------ start sniff ------------------------------')

    def btn_reset_callback(self):

        if(self.snf.running):

            self.snf.running = False
            self.snf.wait()

            print('------------------------------ reset done -------------------------------')

    def paintEvent(self, event):
        
        # graph geometry
        box_x = 10
        box_y = 10
        box_w = 600
        box_h = 450

        # begin painting
        qp = QPainter()
        qp.begin(self)

        # main box
        qp.setPen(QColor(Qt.black))
        qp.fillRect(box_x, box_y, box_w, box_h, QBrush(Qt.SolidPattern))
        
        # player
        px = int(box_x + box_w/2)
        py = int(box_y + box_h/2)
        pr = 4

        qp.setPen(QColor(Qt.green))
        qp.drawEllipse(
            px - pr,
            py - pr,
            2*pr,
            2*pr
        )

        for m in self._markers:

            if(m.is_target):
                qp.setPen(QColor(Qt.red))
            else:
                qp.setPen(QColor(Qt.green))

            x = m.coord.x
            y = m.coord.y

            mx = px + (m.coord.x - self._marker_my.coord.x)*10 - pr
            my = py + (m.coord.y - self._marker_my.coord.y)*10 - pr

            qp.drawEllipse(mx, my, 2*pr, 2*pr)

        # end painting
        qp.end()

        super().paintEvent(event)

    # GAME SIGNALS

    def player_name_received(self, pn):

        print("-------------------------------------player_name_received")

        if(pn.id == self._marker_my.coord.id):
            self._marker_my.name = pn.name
            self.text_my_name.setText(pn.name)

    def player_info_received(self, pi):
        
        print("-------------------------------------player_info_received")

        if(self._marker_my.coord.id == pi.id):

            self._marker_my.coord.id = pi.id
            self._marker_my.coord.x  = pi.x
            self._marker_my.coord.y  = pi.y

            self.text_my_id.setText('%04X'%pi.id)
            self.text_my_coord.setText(f'{pi.x}, {pi.y}')


    def coord_received(self, coord):

        view_box_w = 20
        view_box_h = 10

        # is player
        if(coord.id == self._marker_my.coord.id):
            self._marker_my.coord = coord
            self.text_my_coord.setText(f'{coord.x}, {coord.y}')
        else:
            # is old markers in box?
            for m in self._markers:
                dx = abs(self._marker_my.coord.x - m.coord.x)
                dy = abs(self._marker_my.coord.y - m.coord.y)
                if(dx > view_box_w or dy > view_box_h):
                    self._markers.remove(m)
            
            # is new marker in box?
            dx = abs(self._marker_my.coord.x - coord.x)
            dy = abs(self._marker_my.coord.y - coord.y)
            if(dx < view_box_w or dy < view_box_h):
                # check if is new
                new = True
                cnt = 0
                for m in self._markers:
                    if(m.coord.id == coord.id):
                        self._markers[cnt].coord = coord
                        new = False
                        break
                    cnt += 1
                # if is new, add to list
                if(new):
                    self._markers.append(Marker(True, 'unkown', coord))
                
        self.list_marker.clear()
        for m in self._markers:
            self.list_marker.addItem('%04X, '%m.coord.id + ' %s'%m.name)

        self.update()


    def map_changed(self, map):
        
        if(self._map_id != map.id):
            self._markers.clear()
            self.list_marker.clear()

        self._map_id = map.id
        self.text_map.setText(f'{map.id} : {map.x}, {map.y}')
        self.update()
        

# MAIN ------------------------------------------------------------------------------------------

if __name__ == "__main__":

    # QT application
    app = QApplication(sys.argv)    # Application class
    win = MainWindow()              # Main window class
    win.show()                      # show main window
    app.exec_()                     # run event loop
    run()

    print("*** EXIT ***")