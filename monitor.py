import time
import os
import math
import collections
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class RansomwareDetector(FileSystemEventHandler):
    def __init__(self, watch_dir):
        self.watch_dir = watch_dir
        self.modification_events = collections.deque(maxlen=100)
        
    def calculate_entropy(self, file_path):
        try:
            with open(file_path, 'rb') as f:
                data = f.read(1024 * 10) # read first 10KB
            if not data:
                return 0.0
            entropy = 0
            for x in range(256):
                p_x = float(data.count(x))/len(data)
                if p_x > 0:
                    entropy += - p_x*math.log(p_x, 2)
            return entropy
        except Exception:
            return 0.0

    def on_modified(self, event):
        if event.is_directory:
            return
        
        current_time = time.time()
        self.modification_events.append(current_time)
        
        # Check for rapid modifications (e.g., > 20 modifications in 5 seconds)
        if len(self.modification_events) >= 20:
            if current_time - self.modification_events[0] < 5:
                print("[ALERT] Rapid file modifications detected! Possible ransomware behavior.")
                
        entropy = self.calculate_entropy(event.src_path)
        if entropy > 7.5:
            print(f"[ALERT] High entropy file detected: {event.src_path} (Entropy: {entropy:.2f})")

if __name__ == "__main__":
    path = "./monitor_target"
    if not os.path.exists(path):
        os.makedirs(path)
    print(f"Starting Ransomware Behavior Monitor on {path}...")
    event_handler = RansomwareDetector(path)
    observer = Observer()
    observer.schedule(event_handler, path, recursive=True)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
