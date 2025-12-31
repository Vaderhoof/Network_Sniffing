import sys
import multiprocessing  as mp
from scapy.all          import *
from dataclasses        import dataclass
from PyQt5.QtCore       import *
from PyQt5.QtGui        import *
from PyQt5.QtWidgets    import *
from PyQt5              import uic

# FUNCTIONS -------------------------------------------------------------------------------------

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
class CMD:
    len     : int
    byte    : bytes

@dataclass
class Notice:
    id      : str
    text    : str

@dataclass
class PlayerInfo:
    id      : int
    name    : str

class Sniffer(QThread):

    # member variables

    IP_TARGET   = '211.233.83.85'
    running     = False
    end_run     = False

    # signals

    coord_rev   = pyqtSignal(CoordData)
    map_change  = pyqtSignal(str)
    player_info = pyqtSignal(PlayerInfo)

    # thread process

    def run(self):
        
        # clear variables
        self.running = True
        self.end_run = False

        # sniffering loop
        while self.running:

            # sniff
            packets = sniff(
                filter  = f"ip and host {self.IP_TARGET}",
                store   = True,
                timeout = 1,
                count   = 1
            )

            # parsing
            for pack in packets:
                if((
                        (pack["IP"].sport == 4011 or pack["IP"].dport == 4011) or
                        (pack["IP"].sport == 8000 or pack["IP"].dport == 8000
                    )) and
                    pack["TCP"].flags != 0x10
                ):
                    # data section
                    payload = bytes(pack["TCP"].payload)

                    # divide into cmd
                    cmds = []
                    while(len(payload)>0):
                        tlen = get_i16(payload, 0)
                        cmds.append(CMD(tlen, payload[0:tlen]))
                        payload = payload[tlen:len(payload)]

                    # parsing cmd
                    for cmd in cmds:

                        ctype = get_i16(cmd.byte, 2)

                        if(ctype == 0xee00): # coordinates
                            '''print("** COORD **")'''
                            nod  = get_i16(cmd.byte, 7)
                            for i in range(nod):
                                data = cmd.byte[11+8*i : 11+8*(i+1)]
                                self.coord_rev.emit(CoordData(get_i16(data, 0), get_i16(data, 2), get_i16(data, 4)))

                        elif(ctype == 0x0003): # map change
                            print("** MAP CHANGE **")
                            self.map_change.emit(
                                f'map changed to {get_i16(cmd.byte, 4)} [{get_i16(cmd.byte, 6)}, {get_i16(cmd.byte, 8)}]'
                            )
                            print_hex(cmd.byte)
                    
                        elif(ctype == 0xfd00):  # player id / player name
                            print("** PLAYER INFO **")
                            self.player_info.emit(
                                PlayerInfo(
                                    get_i16(cmd.byte, 11),
                                    cmd.byte[15:63].decode('euc-kr')
                                )
                            )
                            
                        
                        elif(ctype == 0x1100): # 게임 날짜
                            '''print("** GAME DATE **")'''
                            # print(
                            #     '\n날짜 : ',
                            #     f'{get_i32(cmd.byte, 7)}, ',
                            #     f'{get_i32(cmd.byte, 11)}, ',
                            #     f'{get_i32(cmd.byte, 15)}, ',
                            #     f'{get_i32(cmd.byte, 19)}, ',
                            #     '%04X'%get_i32(cmd.byte, 23)
                            # )

                        elif((ctype&0x7300) == 0x7300): # ???????
                            print('\n0x73xx : ', end='')
                            print_hex(cmd.byte)
                            print(
                                f'{get_i32(cmd.byte, 7)}, ',
                                f'{get_i32(cmd.byte, 11)}'
                            )
                            continue

                        elif(ctype == 0xf900): # ??????? to server
                            print('\n0xf900 : ', end='')
                            print_hex(cmd.byte)

                        elif(ctype == 0xfa00): # ??????? from server
                            print(
                                '\n0xfa00 : ',
                                f'{get_i32(cmd.byte, 7)}'
                            )

                        elif(cmd.len == 20): # 마우스 캐릭터 이동 to server
                            continue

                        elif(ctype == 0x0000): # 상단연회
                            continue
                        elif(ctype == 0xc200): # 거대보스 소환
                            continue
                        elif(ctype == 0x8200): # 확성기
                            continue
                        elif(ctype == 0x1500): # 혈투의전장 a단계 b위
                            continue
                        elif(ctype == 0x3C00): # ECHOTEST
                            print('\n** ECHO TEST **')
                            continue

                        else: # unknown
                            print(f"\n{pack['IP'].src} [{pack['IP'].sport}] -> {pack['IP'].dst} [{pack['IP'].dport}]", end='')
                            print(f' length = {cmd.len} cmd = {ctype}')
                            print_hex(cmd.byte)

        # end of thread
        self.end_run = True

# QT --------------------------------------------------------------------------------------------

UILoaded = uic.loadUiType("sniffer.ui")[0]

class MainWindow(UILoaded, QMainWindow):

    _id_player    = 0x0A95
    _coord_player = CoordData(0, 0, 0)
    _coords       = []

    def __init__(self):
        super().__init__()

        # sniffer thread
        self.snf = Sniffer()

        # setup UI with .ui file
        self.setupUi(self)

        # signal definitions
        self.btn_start.clicked.connect(self.btn_start_callback)
        self.btn_reset.clicked.connect(self.btn_reset_callback)

        self.snf.coord_rev.connect(self.coord_received)
        self.snf.map_change.connect(self.map_changed)
        self.snf.player_info.connect(self.player_info_received)


    def paintEvent(self, event):
        
        # graph geometry
        box_x = 10
        box_y = 10
        box_w = 400
        box_h = 300

        # begin painting
        qp = QPainter()
        qp.begin(self)

        # main box
        qp.setPen(QColor(Qt.black))
        qp.fillRect(box_x, box_y, box_w, box_h, QBrush(Qt.SolidPattern))

        # grid
        # qp.setPen(
        #     QPen(
        #         Qt.darkGray,
        #         1,
        #         Qt.DotLine,
        #         Qt.SquareCap,
        #         Qt.RoundJoin
        #     )
        # )
        # qp.drawLine(10, 10, 100, 100)
        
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
        qp.drawText(
            px,
            py + 20,
            '[%04X]'%self._coord_player.id + f'[{self._coord_player.id}]({self._coord_player.x}, {self._coord_player.y})'
        )

        qp.setPen(QColor(Qt.red))
        for c in self._coords:
            ox = px + (c.x - self._coord_player.x)*10 - pr
            oy = py + (c.y - self._coord_player.y)*10 - pr
            qp.drawEllipse(
                ox,
                oy,
                2*pr,
                2*pr
            )

        # end painting
        qp.end()

        super().paintEvent(event)

    def player_info_received(self, info):
        self._id_player = info.id
        print(info)
        self.text_player_id.setText(f'{info.id}')
        self.text_player_name.setText(f'{info.name}')

    def coord_received(self, coord):

        # is player
        if(coord.id == self._id_player):
            self._coord_player = coord

        # is other
        else:
            # remove too far
            for c in self._coords:
                distance = 0#math.dist([c.x, c.y], [self._coord_player.x, self._coord_player.y])
                if(distance > 15):
                    self._coords.remove(c)
            
            # new point distance
            distance = 0#math.dist([coord.x, coord.y], [self._coord_player.x, self._coord_player.y])
            if(distance <= 15):
                # check is new
                new = True
                cnt = 0
                for c in self._coords:
                    if(c.id == coord.id):
                        self._coords[cnt] = coord
                        new = False
                        break
                    cnt += 1
                if(new):
                    self._coords.append(coord)
                
        self.list_id.clear()
        for c in self._coords:
            self.list_id.addItem('%04X'%c.id)

        self.update()

    def map_changed(self, str):
        self._coords.clear()
        self.text_map.setText(str)

    def btn_start_callback(self):
        if(not self.snf.running):
            self.snf.running = True
            self.snf.start()
            print('start done')


    def btn_reset_callback(self):
        if(self.snf.running):
            self.snf.running = False
            while(not self.snf.end_run):
                continue
            print('reset done')
        

# MAIN ------------------------------------------------------------------------------------------

if __name__ == "__main__":

    # QT application
    app = QApplication(sys.argv)    # Application class
    win = MainWindow()              # Main window class
    win.show()                      # show main window
    app.exec_()                     # run event loop

    print("*** EXIT ***")