# Ransomware Behavior Monitor

A Blue Team security tool written in Python that monitors file system activity to detect potential ransomware behaviors.

## Features
- **Heuristic File System Monitoring**: Tracks file modification frequencies to detect rapid, bulk encryption typical of ransomware.
- **Entropy Analysis**: Calculates the Shannon entropy of modified files. Highly encrypted or compressed files exhibit high entropy (>7.5), serving as a strong indicator of ransomware activity.

## Setup
1. Create a virtual environment: `python3 -m venv venv`
2. Install dependencies: `pip install -r requirements.txt`
3. Run the monitor: `python monitor.py`

## Architecture
This project utilizes the `watchdog` library to listen for kernel-level file system events. When an event is triggered, it analyzes the event rate and file contents (entropy).
