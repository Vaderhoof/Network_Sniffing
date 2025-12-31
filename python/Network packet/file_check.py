import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class DirHandler(FileSystemEventHandler):

    def on_created(self, event):

        print(f"파일 생성 : {event.src_path}")
        
        return super().on_created(event)
    
    def on_deleted(self, event):
        
        print(f"파일 삭제 : {event.src_path}")

        return super().on_deleted(event)

    def on_opened(self, event):

        print(f"파일 열기 : {event.src_path}")

        return super().on_opened(event)
    
    def on_modified(self, event):

        print(f"파일 수정 : {event.src_path}")

        return super().on_modified(event)
    


if __name__ == "__main__":
   
    path = r"C:\AKInteractive\Gersang"
    
    ehr = DirHandler()
    obs = Observer()

    obs.schedule(ehr, path, recursive=False)
    obs.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()

    obs.join()