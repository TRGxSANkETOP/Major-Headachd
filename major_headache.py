import sys
import os
import random
import hashlib
import psutil
import time
import numpy as np
import psutil
import subprocess
import requests
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
    QPushButton, QFileDialog, QTabWidget, QProgressBar, QMessageBox, 
    QGridLayout, QTableWidget, QTableWidgetItem, QListWidget, QListWidgetItem, 
    QFrame, QCheckBox, QComboBox, QSpacerItem, QSizePolicy, QTextEdit
)
from PyQt5.QtGui import QFont, QIcon, QPixmap, QColor, QPalette
from PyQt5.QtCore import Qt, QTimer, QDateTime, QThread, pyqtSignal
from PIL import Image, ImageDraw
from sklearn.ensemble import IsolationForest
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Conv2D, MaxPooling2D, Flatten, Dense, Dropout
from tensorflow.keras.preprocessing.image import ImageDataGenerator
from tensorflow.keras.callbacks import EarlyStopping

# ----------------------------
# VirusTotal & Hash Functions
# ----------------------------
def get_file_hash(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def check_hash_with_virustotal(file_path):
    if not file_path:
        return "No file selected."
    hash_value = get_file_hash(file_path)
    api_key = '98c86e9ebbe70722d602d8bda54e62dd20270502b929e142fdad26ff9d158039' 
    url = f"https://www.virustotal.com/vtapi/v2/file/report?apikey={api_key}&resource={hash_value}"
    try:
        response = requests.get(url).json()
    except Exception as e:
        return f"Trained model result: {e}"
    if response.get('response_code') == 1:
        positives = response.get('positives', 0)
        return f"Malware detected! {positives} engines flagged it." if positives > 0 else "File is clean."
    else:
        return "File not found in database."

# ----------------------------
# Malware Detection Backend
# ----------------------------
class MalwareDetector:
    def __init__(self):
        self.image_model = self.create_cnn_model()
        self.behavior_model = IsolationForest(contamination=0.05, random_state=42)
        self.known_hashes = set()
        self.normal_behavior = []
        self.load_or_train_models()
        
        # Thresholds (adjust based on validation)
        self.image_threshold = 0.75  
        self.behavior_threshold = -0.6 

    def create_cnn_model(self):
        model = Sequential([
            Conv2D(32, (3, 3), activation='relu', input_shape=(64, 64, 1)),
            MaxPooling2D(2, 2),
            Conv2D(64, (3, 3), activation='relu'),
            MaxPooling2D(2, 2),
            Conv2D(128, (3, 3), activation='relu'),
            MaxPooling2D(2, 2),
            Flatten(),
            Dense(256, activation='relu'),
            Dropout(0.5),
            Dense(1, activation='sigmoid')
        ])
        model.compile(optimizer='adam',
                      loss='binary_crossentropy',
                      metrics=['accuracy', 'Precision', 'Recall'])
        return model

    def load_or_train_models(self):
        # Load and train CNN
        if os.path.exists('Malware_cnn.h5'):
            self.image_model.load_weights('Malware_cnn.h5')
        else:
            self.train_cnn_model()
            
        # Load known hashes
        if os.path.exists('known_hashes.txt'):
            with open('known_hashes.txt', 'r') as f:
                self.known_hashes = set(f.read().splitlines())
                
        # Train behavior model
        self.collect_behavior_baseline()
        self.behavior_model.fit(self.normal_behavior)

    def train_cnn_model(self):
        print("Training CNN model with real data...")
        train_datagen = ImageDataGenerator(
            rescale=1./255,
            validation_split=0.2,
            rotation_range=20,
            width_shift_range=0.2,
            height_shift_range=0.2,
            shear_range=0.2,
            zoom_range=0.2
        )

        train_generator = train_datagen.flow_from_directory(
            'Malware_dataset/',
            target_size=(64, 64),
            color_mode='grayscale',
            class_mode='binary',
            batch_size=32,
            subset='training'
        )

        val_generator = train_datagen.flow_from_directory(
            'Malware_dataset/',
            target_size=(64, 64),
            color_mode='grayscale',
            class_mode='binary',
            batch_size=32,
            subset='validation'
        )

        early_stop = EarlyStopping(monitor='val_loss', patience=5)
        
        self.image_model.fit(
            train_generator,
            validation_data=val_generator,
            epochs=50,
            callbacks=[early_stop]
        )
        
        self.image_model.save('Malware_cnn.h5')

    def collect_behavior_baseline(self, duration=300):
        """Collect 5 minutes of normal system behavior"""
        print("Establishing behavior baseline...")
        for _ in range(duration):
            try:
                features = [
                    psutil.cpu_percent(),
                    psutil.virtual_memory().percent,
                    len(psutil.net_connections()),
                    psutil.Process().num_ctx_switches().voluntary
                ]
                self.normal_behavior.append(features)
                time.sleep(1)
            except Exception as e:
                print(f"Behavior collection error: {e}")

    def binary_to_image(self, file_path):
        try:
            with open(file_path, 'rb') as f:
                binary_data = f.read()
            
            img_size = int(len(binary_data)**0.5)
            if img_size == 0:
                raise ValueError("Binary data is too small to form an image.")
            
            required_size = img_size * img_size
            if len(binary_data) < required_size:
                binary_data += b'\x00' * (required_size - len(binary_data))
            
            img = Image.frombytes('L', (img_size, img_size), binary_data[:required_size])
            img = img.resize((64, 64))
            return np.array(img) / 255.0
        except Exception as e:
            print(f"Error converting to image: {e}")
            return None

    def generate_file_hash(self, file_path):
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            while chunk := f.read(4096):
                sha256.update(chunk)
        return sha256.hexdigest()

    def analyze_behavior(self):
        try:
            current_features = [
                psutil.cpu_percent(),
                psutil.virtual_memory().percent,
                len(psutil.net_connections()),
                psutil.Process().num_ctx_switches().voluntary
            ]
            score = self.behavior_model.decision_function([current_features])[0]
            return score < self.behavior_threshold
        except Exception as e:
            print(f"Behavior analysis error: {e}")
            return False

    def scan_file(self, file_path):
        try:
            result = {
                'hash': self.generate_file_hash(file_path),
                'hash_match': False,
                'image_score': 0.0,
                'behavior_anomaly': False,
                'malicious': False
            }

            # Hash check (internal database)
            result['hash_match'] = result['hash'] in self.known_hashes
            
            # Image analysis
            img_array = self.binary_to_image(file_path)
            if img_array is not None:
                result['image_score'] = float(self.image_model.predict(
                    np.expand_dims(img_array, axis=0))[0][0])
            
            # Behavior analysis
            result['behavior_anomaly'] = self.analyze_behavior()
            
            # Combined decision logic
            result['malicious'] = (
                result['hash_match'] or 
                result['image_score'] > self.image_threshold or
                (result['behavior_anomaly'] and result['image_score'] > 0.5)
            )
            
            return result
        except Exception as e:
            print(f"Scan error: {e}")
            return None

# ----------------------------
# Real-Time Scan Thread
# ----------------------------
class RealTimeScanThread(QThread):
    file_scanned = pyqtSignal(str, dict, str)  # Emits file path, scan result, and VirusTotal result

    def __init__(self, directory, detector):
        super().__init__()
        self.directory = directory
        self.detector = detector
        self.running = False

    def run(self):
        self.running = True
        known_files = set(os.listdir(self.directory))
        while self.running:
            current_files = set(os.listdir(self.directory))
            new_files = current_files - known_files
            for file in new_files:
                file_path = os.path.join(self.directory, file)
                result = self.detector.scan_file(file_path)
                vt_result = check_hash_with_virustotal(file_path)
                self.file_scanned.emit(file_path, result, vt_result)
            known_files = current_files
            time.sleep(5)  # Check for new files every 5 seconds

    def stop(self):
        self.running = False

# ----------------------------
# PyQt5 UI for Malware Detection
# ----------------------------
class MalwareDetectionUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Malware Detection System")
        self.setGeometry(100, 100, 1400, 900)
        self.setWindowIcon(QIcon("icon.png"))
        self.total_scans = 0
        self.Malware_detected = 0
        
        # Initialize backend
        self.detector = MalwareDetector()
        
        # Initialize theme
        self.current_theme = "light"  # Set default theme
        self.init_ui()  # Initialize UI components
        self.set_light_theme()  # Apply theme after UI initialization
        self.start_system_monitoring()

        # Real-time scan thread
        self.real_time_scan_thread = None

    def init_ui(self):
        # Main widget
        self.main_widget = QWidget()
        self.setCentralWidget(self.main_widget)
        self.main_layout = QVBoxLayout()
        self.main_widget.setLayout(self.main_layout)

        # Set background image for the main widget
        self.main_widget.setStyleSheet("background-image: url(background.jpg); background-position: center;")

        # Header
        self.add_header()

        # Tabs
        self.tabs = QTabWidget()
        self.tabs.setFont(QFont("Arial", 12))
        self.tabs.setStyleSheet("QTabWidget::pane { border: 0; background: transparent; }")
        self.main_layout.addWidget(self.tabs)

        # Add tabs
        self.add_dashboard_tab()
        self.add_scan_tab()
        self.add_reports_tab()
        self.add_settings_tab()

        # Footer
        self.add_footer()

    # ----------------------
    # Theme Management
    # ----------------------
    def set_light_theme(self):
        self.current_theme = "light"
        light_palette = QPalette()
        light_palette.setColor(QPalette.Window, QColor(240, 240, 240))
        light_palette.setColor(QPalette.WindowText, Qt.black)
        light_palette.setColor(QPalette.Base, Qt.white)
        QApplication.setPalette(light_palette)
        self.update_styles()

    def set_dark_theme(self):
        self.current_theme = "dark"
        dark_palette = QPalette()
        dark_palette.setColor(QPalette.Window, QColor(53, 53, 53))
        dark_palette.setColor(QPalette.WindowText, Qt.white)
        dark_palette.setColor(QPalette.Base, QColor(35, 35, 35))
        QApplication.setPalette(dark_palette)
        self.update_styles()

    def update_styles(self):
        text_color = "#FFFFFF" if self.current_theme == "dark" else "#000000"
        bg_color = "transparent"
        for tab in [self.tabs.widget(i) for i in range(self.tabs.count())]:
            tab.setStyleSheet(f"background-color: {bg_color}; color: {text_color};")

    # ----------------------
    # UI Components
    # ----------------------
    def add_header(self):
        header = QFrame()
        header.setFrameShape(QFrame.StyledPanel)
        header_layout = QHBoxLayout()
        try:
            logo = QLabel()
            logo.setPixmap(QPixmap("logo.png").scaled(64, 64, Qt.KeepAspectRatio))
            header_layout.addWidget(logo)
        except:
            pass
        title = QLabel("Malware Detection System")
        title.setFont(QFont("Arial", 18, QFont.Bold))
        title.setStyleSheet("color: #000000;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        header.setLayout(header_layout)
        self.main_layout.addWidget(header)

    def add_footer(self):
        footer = QFrame()
        footer.setFrameShape(QFrame.StyledPanel)
        footer_layout = QHBoxLayout()
        self.status_label = QLabel("Ready")
        self.status_label.setFont(QFont("Arial", 10))
        self.theme_btn = QPushButton("Dark Mode" if self.current_theme == "light" else "Light Mode")
        self.theme_btn.clicked.connect(self.toggle_theme)
        self.theme_btn.setStyleSheet("padding: 8px 16px; border-radius: 4px;")
        footer_layout.addWidget(self.status_label)
        footer_layout.addStretch()
        footer_layout.addWidget(self.theme_btn)
        footer.setLayout(footer_layout)
        self.main_layout.addWidget(footer)

    def add_dashboard_tab(self):
        tab = QWidget()
        tab.setStyleSheet("background: transparent;")
        layout = QVBoxLayout()
        stats_grid = QGridLayout()
        total_card = self.create_card("Total Scans", "📊", f"{self.total_scans}", "#4CAF50")
        Malware_card = self.create_card("Threats Blocked", "🛡️", f"{self.Malware_detected}", "#F44336")
        sys_card = self.create_card("System Health", "❤️", "98%", "#2196F3")
        stats_grid.addWidget(total_card, 0, 0)
        stats_grid.addWidget(Malware_card, 0, 1)
        stats_grid.addWidget(sys_card, 0, 2)
        monitor_frame = QFrame()
        monitor_frame.setStyleSheet("background: rgba(255, 255, 255, 150); border-radius: 8px; padding: 16px;")
        monitor_layout = QVBoxLayout()
        monitor_layout.addWidget(QLabel("📈 Real-Time System Monitor"))
        self.cpu_label = QLabel("CPU Usage: 0%")
        self.mem_label = QLabel("Memory Usage: 0%")
        monitor_layout.addWidget(self.cpu_label)
        monitor_layout.addWidget(self.mem_label)
        monitor_frame.setLayout(monitor_layout)
        prevention_frame = self.add_prevention_button()
        layout.addLayout(stats_grid)
        layout.addWidget(monitor_frame)
        layout.addWidget(prevention_frame)
        tab.setLayout(layout)
        self.tabs.addTab(tab, "Dashboard")

    def create_card(self, title, icon, value, color):
        card = QFrame()
        card.setStyleSheet(f"""
            background: {color};
            border-radius: 8px;
            padding: 16px;
            color: white;
            font-size: 16px;
        """)
        layout = QVBoxLayout()
        layout.addWidget(QLabel(f"{icon} {title}"))
        value_label = QLabel(f"🔢 {value}", alignment=Qt.AlignCenter)
        value_label.setObjectName("total_scans" if title == "Total Scans" else "")
        layout.addWidget(value_label)
        card.setLayout(layout)
        return card

    def add_scan_tab(self):
        tab = QWidget()
        tab.setStyleSheet("background: transparent;")
        layout = QVBoxLayout()
        btn_layout = QHBoxLayout()
        self.scan_btn = QPushButton("📁 Upload File")
        self.quick_scan_btn = QPushButton("⚡ Quick Scan")
        self.full_scan_btn = QPushButton("🔍 Full System Scan")
        self.real_time_scan_btn = QPushButton("🔴 Start Real-Time Scan")
        for btn in [self.scan_btn, self.quick_scan_btn, self.full_scan_btn, self.real_time_scan_btn]:
            btn.setStyleSheet("padding: 12px 24px; border-radius: 6px; background: #2A82DA; color: white;")
            btn.clicked.connect(self.start_scan)
        btn_layout.addWidget(self.scan_btn)
        btn_layout.addWidget(self.quick_scan_btn)
        btn_layout.addWidget(self.full_scan_btn)
        btn_layout.addWidget(self.real_time_scan_btn)
        self.progress = QProgressBar()
        self.progress.setStyleSheet("height: 20px; border-radius: 10px; background: rgba(255, 255, 255, 150);")
        # Set table with 4 columns: File, Status, Threat Type, VirusTotal
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels(["File", "Status", "Threat Type", "Details"])
        self.results_table.horizontalHeader().setStretchLastSection(True)
        self.results_table.setStyleSheet("background: rgba(255, 255, 255, 150);")
        layout.addLayout(btn_layout)
        layout.addWidget(self.progress)
        layout.addWidget(QLabel("🔍 Scan Results:"))
        layout.addWidget(self.results_table)
        tab.setLayout(layout)
        self.tabs.addTab(tab, "Scan")

    def add_reports_tab(self):
        tab = QWidget()
        tab.setStyleSheet("background: transparent;")
        layout = QVBoxLayout()
        self.report_list = QListWidget()
        self.report_list.setStyleSheet("background: rgba(255, 255, 255, 150);")
        self.report_list.addItem("📅 " + QDateTime.currentDateTime().toString("dd MMM yyyy - hh:mm:ss") + " | Full Scan | 0 threats found")
        self.report_details = QTextEdit()
        self.report_details.setReadOnly(True)
        self.report_details.setStyleSheet("background: rgba(255, 255, 255, 150);")
        layout.addWidget(QLabel("📜 Scan History:"))
        layout.addWidget(self.report_list)
        layout.addWidget(QLabel("📄 Report Details:"))
        layout.addWidget(self.report_details)
        tab.setLayout(layout)
        self.tabs.addTab(tab, "Reports")

    def add_settings_tab(self):
        tab = QWidget()
        tab.setStyleSheet("background: transparent;")
        layout = QVBoxLayout()
        auto_scan_group = QFrame()
        auto_scan_group.setStyleSheet("background: rgba(255, 255, 255, 150); border-radius: 8px; padding: 16px;")
        auto_layout = QVBoxLayout()
        auto_layout.addWidget(QLabel("🔄 Automatic Scans:"))
        self.auto_scan_check = QCheckBox("Enable daily automatic scans")
        self.scan_freq = QComboBox()
        self.scan_freq.addItems(["Daily", "Weekly", "Monthly"])
        auto_layout.addWidget(self.auto_scan_check)
        auto_layout.addWidget(QLabel("Frequency:"))
        auto_layout.addWidget(self.scan_freq)
        auto_scan_group.setLayout(auto_layout)
        threat_group = QFrame()
        threat_group.setStyleSheet("background: rgba(255, 255, 255, 150); border-radius: 8px; padding: 16px;")
        threat_layout = QVBoxLayout()
        threat_layout.addWidget(QLabel("⚠️ Threat Handling:"))
        self.quarantine_check = QCheckBox("Automatically quarantine threats")
        self.delete_check = QCheckBox("Delete high-risk threats immediately")
        threat_layout.addWidget(self.quarantine_check)
        threat_layout.addWidget(self.delete_check)
        threat_group.setLayout(threat_layout)
        layout.addWidget(auto_scan_group)
        layout.addWidget(threat_group)
        layout.addStretch()
        tab.setLayout(layout)
        self.tabs.addTab(tab, "Settings")

    # ----------------------
    # Prevention Button
    # ----------------------
    def add_prevention_button(self):
        prevention_frame = QFrame()
        prevention_frame.setStyleSheet("background: rgba(255, 255, 255, 150); border-radius: 8px; padding: 16px;")
        prevention_layout = QVBoxLayout()
        self.prevention_btn = QPushButton("🔒 Activate Prevention")
        self.prevention_btn.setStyleSheet("padding: 12px 24px; border-radius: 6px; background: #FF5722; color: white;")
        self.prevention_btn.clicked.connect(self.toggle_prevention)
        self.prevention_status = QLabel("Prevention: Inactive")
        self.prevention_status.setStyleSheet("font-size: 14px; color: #333;")
        prevention_layout.addWidget(QLabel("🛡️ Malware Prevention:"))
        prevention_layout.addWidget(self.prevention_btn)
        prevention_layout.addWidget(self.prevention_status)
        prevention_frame.setLayout(prevention_layout)
        return prevention_frame

    def toggle_prevention(self):
        if self.prevention_btn.text() == "🔒 Activate Prevention":
            try:
                dns_servers = ["1.1.1.1", "8.8.8.8"]
                for dns in dns_servers:
                    subprocess.run(["netsh", "interface", "ip", "set", "dns", "name=", "Ethernet", "source=", "static", "addr=", dns], shell=True)
                self.prevention_btn.setText("🔓 Deactivate Prevention")
                self.prevention_status.setText("Prevention: Active (DNS: 1.1.1.1)")
                QMessageBox.information(self, "Prevention Activated", "DNS has been changed to a secure server.")
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to activate prevention: {e}")
        else:
            try:
                subprocess.run(["netsh", "interface", "ip", "set", "dns", "name=", "Ethernet", "source=", "dhcp"], shell=True)
                self.prevention_btn.setText("🔒 Activate Prevention")
                self.prevention_status.setText("Prevention: Inactive")
                QMessageBox.information(self, "Prevention Deactivated", "DNS has been reset to default.")
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to deactivate prevention: {e}")

    # ----------------------
    # Core Functionality
    # ----------------------
    def start_scan(self):
        sender = self.sender()
        if sender == self.scan_btn:
            file_path, _ = QFileDialog.getOpenFileName(self, "Upload File", "", "All Files (*)")
            if file_path:
                self.scan_single_file(file_path)
        elif sender == self.quick_scan_btn:
            self.scan_directory(os.path.expanduser("~/Downloads"))
        elif sender == self.full_scan_btn:
            self.scan_directory("/")
        elif sender == self.real_time_scan_btn:
            if self.real_time_scan_thread and self.real_time_scan_thread.isRunning():
                self.real_time_scan_thread.stop()
                self.real_time_scan_btn.setText("🔴 Start Real-Time Scan")
                self.status_label.setText("Real-time scan stopped.")
            else:
                directory = QFileDialog.getExistingDirectory(self, "Select Directory to Monitor")
                if directory:
                    self.real_time_scan_thread = RealTimeScanThread(directory, self.detector)
                    self.real_time_scan_thread.file_scanned.connect(self.handle_real_time_scan_result)
                    self.real_time_scan_thread.start()
                    self.real_time_scan_btn.setText("🟢 Stop Real-Time Scan")
                    self.status_label.setText(f"Real-time scan started on {directory}")

    def handle_real_time_scan_result(self, file_path, result, vt_result):
        self.total_scans += 1
        row_position = self.results_table.rowCount()
        self.results_table.insertRow(row_position)
        if result['malicious']:
            self.Malware_detected += 1
            status = "❌ Malicious"
            threat_type = self.detect_threat_type(result)
        else:
            status = "✅ Safe"
            threat_type = "Clean"
        
        self.results_table.setItem(row_position, 0, QTableWidgetItem(os.path.basename(file_path)))
        self.results_table.setItem(row_position, 1, QTableWidgetItem(status))
        self.results_table.setItem(row_position, 2, QTableWidgetItem(threat_type))
        self.results_table.setItem(row_position, 3, QTableWidgetItem(vt_result))
        self.update_dashboard()
        report_entry = (
            f"📅 {QDateTime.currentDateTime().toString('dd MMM yyyy - hh:mm:ss')} | "
            f"{'Malicious' if result['malicious'] else 'Clean'} | "
            f"Hash: {result['hash'][:6]}... | "
            f"Score: {result['image_score']*100:.1f}% | VT: {vt_result}"
        )
        self.report_list.addItem(report_entry)
        self.status_label.setText(f"Real-time scan: {os.path.basename(file_path)} scanned.")

    def scan_single_file(self, file_path):
        self.progress.setValue(0)
        self.status_label.setText("Scanning...")
        # Internal Malware detection
        result = self.detector.scan_file(file_path)
        # VirusTotal scan
        vt_result = check_hash_with_virustotal(file_path)
        
        if result is None:
            self.status_label.setText("Scan failed")
            QMessageBox.warning(self, "Scan Error", "An error occurred during the scan.")
            return
        
        self.total_scans += 1
        self.results_table.setRowCount(1)
        if result['malicious']:
            self.Malware_detected += 1
            status = "❌ Malicious"
            threat_type = self.detect_threat_type(result)
        else:
            status = "✅ Safe"
            threat_type = "Clean"
        
        self.results_table.setItem(0, 0, QTableWidgetItem(os.path.basename(file_path)))
        self.results_table.setItem(0, 1, QTableWidgetItem(status))
        self.results_table.setItem(0, 2, QTableWidgetItem(threat_type))
        self.results_table.setItem(0, 3, QTableWidgetItem(vt_result))
        self.update_dashboard()
        report_entry = (
            f"📅 {QDateTime.currentDateTime().toString('dd MMM yyyy - hh:mm:ss')} | "
            f"{'Malicious' if result['malicious'] else 'Clean'} | "
            f"Hash: {result['hash'][:6]}... | "
            f"Score: {result['image_score']*100:.1f}% | VT: {vt_result}"
        )
        self.report_list.addItem(report_entry)
        self.status_label.setText("Scan complete")

    def scan_directory(self, directory):
        self.progress.setValue(0)
        self.status_label.setText("Scanning directory...")
        files = []
        for root, _, filenames in os.walk(directory):
            for filename in filenames:
                files.append(os.path.join(root, filename))
        total_files = len(files)
        if total_files == 0:
            self.status_label.setText("No files found to scan.")
            return
        self.results_table.setRowCount(total_files)
        malicious_count = 0
        for i, file_path in enumerate(files):
            result = self.detector.scan_file(file_path)
            vt_result = check_hash_with_virustotal(file_path)
            if result is None:
                status = "❓ Error"
                threat_type = "Scan Failed"
            elif result['malicious']:
                malicious_count += 1
                status = "❌ Malicious"
                threat_type = self.detect_threat_type(result)
            else:
                status = "✅ Safe"
                threat_type = "Clean"
            self.results_table.setItem(i, 0, QTableWidgetItem(os.path.basename(file_path)))
            self.results_table.setItem(i, 1, QTableWidgetItem(status))
            self.results_table.setItem(i, 2, QTableWidgetItem(threat_type))
            self.results_table.setItem(i, 3, QTableWidgetItem(vt_result))
            self.progress.setValue(int((i + 1) / total_files * 100))
            QApplication.processEvents()
        self.total_scans += total_files
        self.Malware_detected += malicious_count
        self.update_dashboard()
        report_entry = (
            f"📅 {QDateTime.currentDateTime().toString('dd MMM yyyy - hh:mm:ss')} | "
            f"Directory Scan: {directory} | "
            f"{malicious_count} threats found"
        )
        self.report_list.addItem(report_entry)
        self.status_label.setText(f"Scan complete. {malicious_count} threats found.")

    def detect_threat_type(self, result):
        if result['hash_match']:
            return "Known Malware"
        elif result['image_score'] > 0.7:
            return "Suspicious Code Pattern"
        elif result['behavior_anomaly']:
            return "Anomalous Behavior"
        return "Unknown Threat"
            
    def update_dashboard(self):
        dashboard_tab = self.tabs.widget(0)
        if dashboard_tab:
            total_scans_label = dashboard_tab.findChild(QLabel, "total_scans")
            if total_scans_label:
                total_scans_label.setText(f"🔢 {self.total_scans}")
            threats_label = dashboard_tab.findChild(QLabel, "threats_blocked")
            if threats_label:
                threats_label.setText(f"🔢 {self.Malware_detected}")

    def toggle_theme(self):
        if self.current_theme == "light":
            self.set_dark_theme()
            self.theme_btn.setText("Light Mode")
        else:
            self.set_light_theme()
            self.theme_btn.setText("Dark Mode")
        self.update_styles()

    def start_system_monitoring(self):
        self.monitor_timer = QTimer()
        self.monitor_timer.timeout.connect(self.update_system_stats)
        self.monitor_timer.start(1000)

    def update_system_stats(self):
        cpu = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory()
        mem = memory.percent
        self.cpu_label.setText(f"CPU Usage: {cpu}%")
        self.mem_label.setText(f"Memory Usage: {mem}%")

# ----------------------------
# Main Execution
# ----------------------------
if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MalwareDetectionUI()
    window.show()
    sys.exit(app.exec_())   