# Ransomware Behavior Monitor

A lightweight Python daemon that monitors file system events for behavioral indicators of ransomware activity, utilizing mathematical entropy and operation velocity analysis.

## 📖 Complete Brief
Modern ransomware often circumvents traditional antivirus software by generating polymorphic executables. However, the *behavior* of ransomware—rapidly opening, encrypting, and saving hundreds of files—remains largely consistent. This project acts as a last line of defense. By hooking into the operating system's file events using the `watchdog` library, it monitors a specific directory in real time. It looks for two primary indicators of compromise (IoCs):
1. **Operation Velocity:** Modifying an abnormally high number of files within a short time window (e.g., 20 files in under 5 seconds).
2. **File Entropy:** Calculating the Shannon entropy of modified files. Encrypted data is highly random and therefore possesses an entropy score approaching 8.0, whereas normal text or documents have much lower scores. 

## ✨ Features
- **Heuristic Behavioral Detection:** Spots malicious action patterns rather than static file signatures.
- **Real-Time Entropy Calculation:** Reads file headers as they are modified to detect the high-entropy signature of encryption.
- **Lightweight Daemon:** Implemented using `watchdog` for minimal CPU and memory overhead during continuous operation.

## 🛠 Prerequisites
- Python 3.x
- `watchdog`

## 🚀 How to Run

1. **Navigate to the monitor directory:**
   ```bash
   cd ./ransomware-behavior-monitor/
   ```

2. **Install dependencies:**
   ```bash
   pip3 install -r requirements.txt
   ```

3. **Run the monitor:**
   ```bash
   python3 monitor.py
   ```
   *(Note: The script automatically creates a `./monitor_target` directory to watch if it doesn't already exist).*

4. **Testing the Detection Logic:**
   Leave the script running in terminal A. Open terminal B and quickly create several files or dump highly randomized, encrypted data into `./monitor_target` to trigger the alerts:
   ```text
   Starting Ransomware Behavior Monitor on ./monitor_target...
   [ALERT] Rapid file modifications detected! Possible ransomware behavior.
   [ALERT] High entropy file detected: ./monitor_target/encrypted.dat (Entropy: 7.95)
   ```
