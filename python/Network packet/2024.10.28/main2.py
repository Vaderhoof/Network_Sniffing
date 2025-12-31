import sys  # 시스템 관련 기능을 사용할 수 있는 모듈
import multiprocessing as mp  # 멀티프로세싱을 위한 모듈 (현재 사용되지 않음)
import struct  # 바이트 데이터를 구조체로 변환할 수 있는 모듈
from scapy.all import *  # 패킷 캡처 및 분석을 위한 Scapy 라이브러리
from dataclasses import dataclass  # 데이터 저장을 위한 간단한 클래스를 만들기 위한 모듈
from PyQt5.QtCore import *  # Qt 애플리케이션의 핵심 기능을 제공하는 모듈
from PyQt5.QtGui import *  # 그래픽 관련 기능을 제공하는 모듈
from PyQt5.QtWidgets import *  # GUI 위젯을 제공하는 모듈
from PyQt5 import uic  # Qt Designer로 만든 UI 파일을 로드할 수 있는 모듈

# FUNCTIONS -------------------------------------------------------------------------------------

def get_f32(byte, index):  # 4바이트를 부동 소수점으로 변환하는 함수
    return struct.unpack('<f', byte[index:index+4])  # 리틀 엔디안 방식으로 변환

def get_f16(byte, index):  # 2바이트를 부동 소수점으로 변환하는 함수
    return struct.unpack('<f', byte[index:index+2])  # 리틀 엔디안 방식으로 변환

def get_i32(byte, index):  # 4바이트를 정수로 변환하는 함수
    return int.from_bytes(byte[index:index+4], byteorder='little')  # 리틀 엔디안 방식으로 변환

def get_i16(byte, index):  # 2바이트를 정수로 변환하는 함수
    return int.from_bytes(byte[index:index+2], byteorder='little')  # 리틀 엔디안 방식으로 변환

def remove_from_array(bytes, i, l):  # 바이트 배열에서 특정 부분을 제거하는 함수
    return bytes[0:i] + bytes[i+l:len(bytes)]  # 인덱스 i부터 길이 l까지 제거

def print_hex(data):  # 바이트 데이터를 16진수로 출력하는 함수
    for b in data:
        print('%02x ' % b, end='')  # 각 바이트를 2자리 16진수로 출력
    print('')  # 줄바꿈

def print_byte(data):  # 바이트 데이터를 10진수로 출력하는 함수
    for b in data:
        print('%3d ' % b, end='')  # 각 바이트를 3자리 10진수로 출력
    print('')  # 줄바꿈

# SNIFFER ---------------------------------------------------------------------------------------

@dataclass
class CoordData:  # 좌표 데이터를 위한 데이터 클래스
    id: int  # 좌표 ID
    x: int  # X 좌표
    y: int  # Y 좌표

@dataclass
class Marker:  # 마커를 위한 데이터 클래스
    is_target: bool  # 마커가 목표인지 여부
    name: str  # 마커의 이름
    coord: CoordData  # 좌표 데이터

@dataclass
class CMD:  # 명령을 위한 데이터 클래스
    len: int  # 명령 길이
    byte: bytes  # 명령의 바이트 데이터

@dataclass
class Notice:  # 공지를 위한 데이터 클래스
    id: str  # 공지 ID
    text: str  # 공지 내용

@dataclass
class PlayerName:  # 플레이어 이름을 위한 데이터 클래스
    id: int  # 플레이어 ID
    name: str  # 플레이어 이름

@dataclass
class PlayerInfo:  # 플레이어 정보를 위한 데이터 클래스
    id: int  # 플레이어 ID
    x: int  # X 좌표
    y: int  # Y 좌표
    type: int  # 플레이어 타입
    power: int  # 플레이어 힘
    etc: bytes  # 추가 정보

@dataclass
class MapInfo:  # 맵 정보를 위한 데이터 클래스
    id: int  # 맵 ID
    x: int  # X 좌표
    y: int  # Y 좌표

class Sniffer(QThread):  # 패킷 스니퍼를 위한 스레드 클래스

    # member variables
    IP_TARGET = '211.233.83.98'  # 테스트 서버 IP
    running = False  # 스니퍼 실행 여부를 나타내는 변수

    # signals
    coord_change = pyqtSignal(CoordData)  # 좌표 변화 신호
    map_change = pyqtSignal(MapInfo)  # 맵 변화 신호
    player_name = pyqtSignal(PlayerName)  # 플레이어 이름 신호
    player_info = pyqtSignal(PlayerInfo)  # 플레이어 정보 신호

    # functions

    def parsing(self, packets):  # 패킷을 파싱하는 메서드
        for pack in packets:  # 수신된 패킷 순회
            payload = bytes(pack["TCP"].payload)  # TCP 패킷의 페이로드를 바이트로 변환

            # divide into cmd
            cmds = []  # 명령 리스트 초기화
            while(len(payload) > 0):  # 페이로드가 남아 있는 동안 루프
                tlen = get_i16(payload, 0)  # 첫 2바이트에서 명령 길이 읽기
                if(tlen == 0):  # 길이가 0이면 종료
                    break
                elif(len(payload) < tlen):  # 남은 페이로드가 짧으면 가능한 만큼 읽기
                    tlen = len(payload)
                    cmds.append(CMD(tlen, payload[0:tlen]))  # 명령 추가
                    break
                cmds.append(CMD(tlen, payload[0:tlen]))  # 명령 추가
                payload = payload[tlen:len(payload)]  # 읽은 부분 제거

            # parsing cmds
            for cmd in cmds:  # 수집한 명령 순회
                ctype = get_i16(cmd.byte, 2)  # 명령 타입 결정
                
                # SEND TO 4011 SERVER
                if((pack["IP"].dport == 4011) and pack["TCP"].flags != 0x10):  # 4011 포트 송신 확인
                    if(ctype == 0x0003):  # 맵 변경
                        self.map_change.emit(MapInfo(get_i16(cmd.byte, 4), get_i16(cmd.byte, 6), get_i16(cmd.byte, 8)))  # 맵 변화 신호 발신
                    else:  # 알 수 없는 명령
                        print(f"\n{pack['IP'].src} [{pack['IP'].sport}] -> {pack['IP'].dst} [{pack['IP'].dport}]")  # 패킷 정보 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        print(f'* length = {cmd.len}')  # 명령 길이 출력

                # RECEIVE FROM 4011 SERVER
                if((pack["IP"].sport == 4011) and pack["TCP"].flags != 0x10):  # 4011 포트 수신 확인
                    if(ctype == 0x0000):  # 특정 타입 패킷 무시
                        continue
                    else:  # 알 수 없는 명령
                        print(f"\n{pack['IP'].src} [{pack['IP'].sport}] -> {pack['IP'].dst} [{pack['IP'].dport}]")  # 패킷 정보 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        print(f'* length = {cmd.len}')  # 명령 길이 출력

                # SEND TO 8000 SERVER
                if((pack["IP"].dport == 8000) and pack["TCP"].flags != 0x10):  # 8000 포트 송신 확인
                    if(ctype == 0x0001):  # 캐릭터 이름
                        print('캐릭터 이름 : %s' % cmd.byte[12:cmd.len].decode('euc-kr'))  # 캐릭터 이름 출력
                    elif(cmd.len == 20):  # 캐릭터 움직임
                        print('캐릭터 움직임')  # 캐릭터 움직임 정보 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        for b in cmd.byte:  # 각 바이트에 대해
                            x = b ^ cmd.byte[2]  # XOR 연산 수행
                            print('%02x ' % x, end='')  # 결과 출력
                        print('')  # 줄바꿈
                    elif((ctype & 0x7300) == 0x7300):  # 특정 패턴 확인
                        print('10으로 시작')  # 특정 패턴 확인 메시지 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        for b in cmd.byte:  # 각 바이트에 대해
                            x = b ^ cmd.byte[2]  # XOR 연산 수행
                            print('%02x ' % x, end='')  # 결과 출력
                        print('')  # 줄바꿈
                    else:  # 알 수 없는 명령
                        print(f"\n{pack['IP'].src} [{pack['IP'].sport}] -> {pack['IP'].dst} [{pack['IP'].dport}]")  # 패킷 정보 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        print(f'* length = {cmd.len}')  # 명령 길이 출력
                        for b in cmd.byte[3:cmd.len]:  # 바이트 배열의 일부에 대해
                            x = b ^ cmd.byte[2]  # XOR 연산 수행
                            print('%02x ' % x, end='')  # 결과 출력
                        print('')  # 줄바꿈

                # RECEIVE FROM 8000 SERVER
                if((pack["IP"].sport == 8000) and pack["TCP"].flags != 0x10):  # 8000 포트 수신 확인
                    if(ctype == 0xee00):  # 좌표 변경
                        nod = get_i16(cmd.byte, 7)  # 좌표 수 읽기
                        for i in range(nod):  # 각 좌표에 대해
                            data = cmd.byte[11 + 8*i : 11 + 8*(i+1)]  # 데이터 슬라이스
                            self.coord_change.emit(CoordData(get_i16(data, 0), get_i16(data, 2), get_i16(data, 4)))  # 좌표 변화 신호 발신
                    elif(ctype == 0xfd00):  # 유저 이름
                        try:
                            name = cmd.byte[15:63].decode('euc-kr')  # 이름 디코딩
                        except:
                            name = 'unkown'  # 이름을 알 수 없는 경우
                        self.player_name.emit(  # 플레이어 이름 신호 발신
                            PlayerName(
                                get_i16(cmd.byte, 11),  # ID 읽기
                                name  # 이름
                            )
                        )
                    elif(ctype == 0xf800):  # 주변 정보
                        continue  # 무시
                    elif(ctype == 0xf900):  # 유저 정보
                        self.player_info.emit(  # 플레이어 정보 신호 발신
                            PlayerInfo(
                                get_i16(cmd.byte, 7),  # ID
                                get_i16(cmd.byte, 9),  # X 좌표
                                get_i16(cmd.byte, 11),  # Y 좌표
                                get_i16(cmd.byte, 13),  # 타입
                                get_i32(cmd.byte, 15),  # 힘
                                cmd.byte[19:cmd.len]  # 추가 정보
                            )
                        )
                    elif(ctype == 0xfa00):  # 알 수 없는 타입
                        continue  # 무시
                        print('\t\t0xfa00 : ', f'{get_i32(cmd.byte, 7)}')  # 디버깅용 출력
                    elif(ctype == 0x1100):  # 게임 날짜
                        continue  # 무시
                        print('\n날짜 : ', f'{get_i32(cmd.byte, 7)}, ', f'{get_i32(cmd.byte, 11)}, ', f'{get_i32(cmd.byte, 15)}, ', f'{get_i32(cmd.byte, 19)}, ', '%04X' % get_i32(cmd.byte, 23))  # 날짜 출력
                    elif(ctype == 0x8200):  # 확성기
                        continue  # 무시
                    elif(ctype == 0xc200):  # 거대보스 소환
                        continue  # 무시
                    elif(ctype == 0x1500):  # 혈투의전장 a단계 b위
                        continue  # 무시
                    elif(ctype == 0x3C00):  # ECHOTEST
                        continue  # 무시
                    else:  # 알 수 없는 명령
                        print(f"\n{pack['IP'].src} [{pack['IP'].sport}] -> {pack['IP'].dst} [{pack['IP'].dport}]")  # 패킷 정보 출력
                        print_hex(cmd.byte)  # 바이트 데이터 출력
                        print(f'* length = {cmd.len}')  # 명령 길이 출력
                        for b in cmd.byte[3:cmd.len]:  # 바이트 배열의 일부에 대해
                            x = b ^ cmd.byte[2]  # XOR 연산 수행
                            print('%02x ' % x, end='')  # 결과 출력
                        print('')  # 줄바꿈

    def stop(self, x):  # 스니퍼를 멈추는 함수
        return not self.running  # 현재 실행 상태를 반환

    # thread process

    def run(self):  # 스레드 실행 메서드
        sniff(  # 패킷 스니핑 시작
            filter=f"ip and host {self.IP_TARGET}",  # 필터 설정
            prn=self.parsing,  # 패킷 처리 함수 지정
            stop_filter=self.stop  # 멈춤 필터 지정
        )

# QT --------------------------------------------------------------------------------------------

UILoaded = uic.loadUiType("sniffer.ui")[0]  # UI 파일 로드

class MainWindow(UILoaded, QMainWindow):  # 메인 윈도우 클래스

    _map_id = 0  # 현재 맵 ID
    _marker_my = Marker(False, '', CoordData(0x0cdc, 0, 0))  # 나의 마커 초기화
    _markers = []  # 모든 마커 리스트

    def __init__(self):  # 생성자
        super().__init__()  # 부모 클래스 초기화

        # sniffer thread
        self.snf = Sniffer()  # Sniffer 클래스 인스턴스 생성

        # setup UI with .ui file
        self.setupUi(self)  # UI 설정

        # signal definitions
        self.btn_start.clicked.connect(self.btn_start_callback)  # 시작 버튼 클릭 시
        self.btn_reset.clicked.connect(self.btn_reset_callback)  # 리셋 버튼 클릭 시

        self.snf.coord_change.connect(self.coord_received)  # 좌표 변화 신호 연결
        self.snf.map_change.connect(self.map_changed)  # 맵 변화 신호 연결
        self.snf.player_info.connect(self.player_info_received)  # 플레이어 정보 신호 연결
        self.snf.player_name.connect(self.player_name_received)  # 플레이어 이름 신호 연결

    # UI SIGNALS

    def btn_start_callback(self):  # 시작 버튼 콜백
        if(not self.snf.running):  # 스니퍼가 실행 중이지 않으면
            self._markers.clear()  # 마커 리스트 초기화
            self.list_marker.clear()  # 리스트 위젯 초기화

            self.snf.running = True  # 스니퍼 실행 상태 변경
            self.snf.start()  # 스니퍼 스레드 시작

            print('------------------------------ start sniff ------------------------------')  # 디버깅 메시지 출력

    def btn_reset_callback(self):  # 리셋 버튼 콜백
        if(self.snf.running):  # 스니퍼가 실행 중이면
            self.snf.running = False  # 스니퍼 실행 상태 변경
            self.snf.wait()  # 스레드가 종료될 때까지 대기

            print('------------------------------ reset done -------------------------------')  # 디버깅 메시지 출력

    def paintEvent(self, event):  # 페인팅 이벤트 메서드
        # graph geometry
        box_x = 10  # 박스 X 위치
        box_y = 10  # 박스 Y 위치
        box_w = 600  # 박스 너비
        box_h = 450  # 박스 높이

        # begin painting
        qp = QPainter()  # QPainter 인스턴스 생성
        qp.begin(self)  # 페인팅 시작

        # main box
        qp.setPen(QColor(Qt.black))  # 검은색 펜 설정
        qp.fillRect(box_x, box_y, box_w, box_h, QBrush(Qt.SolidPattern))  # 박스 채우기
        
        # player
        px = int(box_x + box_w/2)  # 플레이어 X 위치
        py = int(box_y + box_h/2)  # 플레이어 Y 위치
        pr = 4  # 플레이어 반지름

        qp.setPen(QColor(Qt.green))  # 녹색 펜 설정
        qp.drawEllipse(  # 플레이어 원 그리기
            px - pr,
            py - pr,
            2 * pr,
            2 * pr
        )

        for m in self._markers:  # 모든 마커에 대해
            if(m.is_target):  # 목표 마커인지 확인
                qp.setPen(QColor(Qt.red))  # 빨간색 펜 설정
            else:
                qp.setPen(QColor(Qt.green))  # 녹색 펜 설정

            x = m.coord.x  # 마커 X 좌표
            y = m.coord.y  # 마커 Y 좌표

            mx = px + (m.coord.x - self._marker_my.coord.x) * 10 - pr  # 마커의 실제 X 위치
            my = py + (m.coord.y - self._marker_my.coord.y) * 10 - pr  # 마커의 실제 Y 위치

            qp.drawEllipse(mx, my, 2 * pr, 2 * pr)  # 마커 원 그리기

        # end painting
        qp.end()  # 페인팅 종료

        super().paintEvent(event)  # 부모 페인팅 이벤트 호출

    # GAME SIGNALS

    def player_name_received(self, pn):  # 플레이어 이름 수신 처리
        print("-------------------------------------player_name_received")  # 디버깅 메시지 출력

        if(pn.id == self._marker_my.coord.id):  # 내 마커 ID와 비교
            self._marker_my.name = pn.name  # 이름 저장
            self.text_my_name.setText(pn.name)  # UI에 이름 표시

    def player_info_received(self, pi):  # 플레이어 정보 수신 처리
        print("-------------------------------------player_info_received")  # 디버깅 메시지 출력

        if(self._marker_my.coord.id == pi.id):  # 내 마커 ID와 비교
            self._marker_my.coord.id = pi.id  # ID 업데이트
            self._marker_my.coord.x = pi.x  # X 좌표 업데이트
            self._marker_my.coord.y = pi.y  # Y 좌표 업데이트

            self.text_my_id.setText('%04X' % pi.id)  # UI에 ID 표시
            self.text_my_coord.setText(f'{pi.x}, {pi.y}')  # UI에 좌표 표시

    def coord_received(self, coord):  # 좌표 변화 수신 처리
        view_box_w = 20  # 뷰 박스 너비
        view_box_h = 10  # 뷰 박스 높이

        # is player
        if(coord.id == self._marker_my.coord.id):  # 내 마커 ID와 비교
            self._marker_my.coord = coord  # 내 마커 좌표 업데이트
            self.text_my_coord.setText(f'{coord.x}, {coord.y}')  # UI에 좌표 표시
        else:
            # is old markers in box?
            for m in self._markers:  # 모든 마커에 대해
                dx = abs(self._marker_my.coord.x - m.coord.x)  # X 좌표 차이
                dy = abs(self._marker_my.coord.y - m.coord.y)  # Y 좌표 차이
                if(dx > view_box_w or dy > view_box_h):  # 뷰 박스 밖이면
                    self._markers.remove(m)  # 마커 제거
            
            # is new marker in box?
            dx = abs(self._marker_my.coord.x - coord.x)  # X 좌표 차이
            dy = abs(self._marker_my.coord.y - coord.y)  # Y 좌표 차이
            if(dx < view_box_w or dy < view_box_h):  # 뷰 박스 안이면
                # check if is new
                new = True  # 새로운 마커 여부
                cnt = 0  # 카운터 초기화
                for m in self._markers:  # 모든 마커에 대해
                    if(m.coord.id == coord.id):  # 마커 ID 비교
                        self._markers[cnt].coord = coord  # 기존 마커 업데이트
                        new = False  # 새로운 마커 아님
                        break
                    cnt += 1
                # if is new, add to list
                if(new):  # 새로운 마커라면
                    self._markers.append(Marker(True, 'unkown', coord))  # 마커 추가
                
        self.list_marker.clear()  # 리스트 초기화
        for m in self._markers:  # 모든 마커에 대해
            self.list_marker.addItem('%04X, ' % m.coord.id + ' %s' % m.name)  # UI에 마커 추가

        self.update()  # UI 업데이트

    def map_changed(self, map):  # 맵 변화 수신 처리
        if(self._map_id != map.id):  # 맵 ID가 다르면
            self._markers.clear()  # 마커 리스트 초기화
            self.list_marker.clear()  # 리스트 위젯 초기화

        self._map_id = map.id  # 맵 ID 업데이트
        self.text_map.setText(f'{map.id} : {map.x}, {map.y}')  # UI에 맵 정보 표시
        self.update()  # UI 업데이트

# MAIN ------------------------------------------------------------------------------------------

if __name__ == "__main__":  # 메인 프로그램 시작
    app = QApplication(sys.argv)  # QApplication 인스턴스 생성
    win = MainWindow()  # MainWindow 인스턴스 생성
    win.show()  # 메인 윈도우 표시
    app.exec_()  # 이벤트 루프 실행

    print("*** EXIT ***")  # 종료 메시지 출력
