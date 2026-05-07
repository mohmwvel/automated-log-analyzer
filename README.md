# Automated Log Analyzer

A comprehensive log analysis tool that detects security threats in Apache, SSH, and firewall logs using rule-based detection and machine learning anomaly detection.

## Features

- **Multi-format Log Parsing**: Supports Apache access logs, SSH authentication logs, and firewall logs
- **Threat Detection**: Identifies brute force attacks, port scans, suspicious IPs, and repeated errors
- **Machine Learning**: Isolation Forest algorithm for anomaly detection on IP behavior patterns
- **Web Dashboard**: Streamlit-based UI for uploading logs and visualizing results
- **Command-line Interface**: Analyze logs directly from terminal
- **Sample Data Generation**: Built-in demo for testing with synthetic log data

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/mohmwvel/automated-log-analyzer.git
   cd automated-log-analyzer
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run the demo:
   ```bash
   python demo.py
   ```

4. Launch the web dashboard:
   ```bash
   streamlit run dashboard.py
   ```
   Open http://localhost:8501 in your browser.

5. Analyze logs from command line:
   ```bash
   python analyzer.py path/to/logfile.log
   ```

## Project Structure

- `analyzer.py` - Core log parsing and threat detection logic
- `ml_model.py` - Machine learning anomaly detection using Isolation Forest
- `dashboard.py` - Streamlit web interface
- `demo.py` - Sample log generation and demonstration
- `requirements.txt` - Python dependencies

## Usage

Upload log files through the web dashboard or process them via the command-line analyzer. The system automatically detects log formats and applies multiple detection algorithms to identify potential security threats.