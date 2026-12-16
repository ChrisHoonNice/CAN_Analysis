import csv
import sys
from datetime import datetime

import can
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from uds_decoder import IsoTpDecoder, decode_uds_payload, parse_can_id_filter


class CanListener(QThread):
    frame_received = pyqtSignal(object)
    error_occurred = pyqtSignal(str)

    def __init__(self, interface, channel, bitrate, parent=None):
        super().__init__(parent)
        self.interface = interface
        self.channel = channel
        self.bitrate = bitrate
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    def run(self):
        bus = None
        try:
            channel = self.channel
            if self.interface == "gs_usb":
                channel = int(channel)

            bus = can.Bus(
                interface=self.interface,
                channel=channel,
                bitrate=self.bitrate,
                receive_own_messages=False,
            )
            while not self._stop_requested:
                message = bus.recv(timeout=0.1)
                if message is not None:
                    self.frame_received.emit(message)
        except Exception as exc:
            self.error_occurred.emit(str(exc))
        finally:
            if bus is not None:
                bus.shutdown()


class CanAnalyzerWindow(QMainWindow):
    MAX_ROWS = 5000

    def __init__(self):
        super().__init__()
        self.setWindowTitle("UDS CAN Analyzer — 수신 전용")
        self.resize(1120, 680)
        self.listener = None
        self.decoder = IsoTpDecoder()
        self.last_error = ""
        self._build_ui()

    def _build_ui(self):
        central = QWidget(self)
        root = QVBoxLayout(central)
        controls = QHBoxLayout()

        controls.addWidget(QLabel("인터페이스"))
        self.interface_combo = QComboBox()
        self.interface_combo.addItem("SLCAN (USB COM 포트)", "slcan")
        self.interface_combo.addItem("gs_usb (장치 인덱스)", "gs_usb")
        controls.addWidget(self.interface_combo)

        controls.addWidget(QLabel("채널"))
        self.channel_edit = QLineEdit("COM3")
        self.channel_edit.setMaximumWidth(110)
        self.channel_edit.setToolTip("SLCAN: COM 포트 (예: COM3), gs_usb: 장치 인덱스 (예: 0)")
        controls.addWidget(self.channel_edit)
        self.interface_combo.currentIndexChanged.connect(self._update_channel_hint)

        controls.addWidget(QLabel("Bitrate"))
        self.bitrate_combo = QComboBox()
        for bitrate in (125000, 250000, 500000, 800000, 1000000):
            self.bitrate_combo.addItem(f"{bitrate // 1000} kbit/s", bitrate)
        self.bitrate_combo.setCurrentIndex(2)
        controls.addWidget(self.bitrate_combo)

        controls.addWidget(QLabel("CAN ID 필터"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("전체 또는 7E8, 0x7E9")
        self.filter_edit.setMaximumWidth(190)
        controls.addWidget(self.filter_edit)

        self.start_button = QPushButton("수신 시작")
        self.start_button.clicked.connect(self.start_listening)
        controls.addWidget(self.start_button)

        self.stop_button = QPushButton("중지")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_listening)
        controls.addWidget(self.stop_button)

        self.clear_button = QPushButton("화면 지우기")
        self.clear_button.clicked.connect(self.clear_table)
        controls.addWidget(self.clear_button)

        self.export_button = QPushButton("CSV 저장")
        self.export_button.clicked.connect(self.export_csv)
        controls.addWidget(self.export_button)
        root.addLayout(controls)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["시간", "CAN ID", "DLC", "데이터", "UDS 해석"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        root.addWidget(self.table)

        note = QLabel(
            "수신 전용입니다. 이 앱은 CAN/UDS 요청을 전송하거나 ECU를 제어하지 않습니다. "
            "UDS 응답은 외부에서 이미 발생한 통신이 있을 때만 표시됩니다."
        )
        note.setWordWrap(True)
        root.addWidget(note)
        self.setCentralWidget(central)
        self.statusBar().showMessage("어댑터를 연결하고 인터페이스, 채널, bitrate를 선택하세요.")

    def _update_channel_hint(self):
        if self.interface_combo.currentData() == "gs_usb":
            self.channel_edit.setText("0")
            self.channel_edit.setToolTip("연결된 gs_usb 장치 인덱스 (예: 0)")
        else:
            self.channel_edit.setText("COM3")
            self.channel_edit.setToolTip("SLCAN USB 직렬 포트 (예: COM3)")

    def start_listening(self):
        if self.listener is not None and self.listener.isRunning():
            return

        interface = self.interface_combo.currentData()
        channel = self.channel_edit.text().strip()
        if not channel:
            QMessageBox.warning(self, "채널 필요", "COM 포트 또는 장치 인덱스를 입력하세요.")
            return
        if interface == "gs_usb":
            try:
                int(channel)
            except ValueError:
                QMessageBox.warning(self, "잘못된 채널", "gs_usb 채널은 정수 장치 인덱스여야 합니다.")
                return

        self.last_error = ""
        self.decoder.reset()
        self.listener = CanListener(
            interface=interface,
            channel=channel,
            bitrate=self.bitrate_combo.currentData(),
            parent=self,
        )
        self.listener.frame_received.connect(self.add_frame)
        self.listener.error_occurred.connect(self.show_listener_error)
        self.listener.finished.connect(self.listener_finished)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.statusBar().showMessage("CAN 어댑터 연결 및 수신 시작 중...")
        self.listener.start()

    def stop_listening(self):
        if self.listener is not None and self.listener.isRunning():
            self.stop_button.setEnabled(False)
            self.statusBar().showMessage("수신을 중지하는 중...")
            self.listener.stop()

    def listener_finished(self):
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.statusBar().showMessage(
            f"어댑터 오류: {self.last_error}" if self.last_error else "수신이 중지되었습니다."
        )

    def show_listener_error(self, message):
        self.last_error = message
        QMessageBox.critical(
            self,
            "CAN 어댑터 오류",
            f"{message}\n\n인터페이스, 채널, bitrate와 어댑터 드라이버를 확인하세요.",
        )

    def add_frame(self, message):
        try:
            id_filter = parse_can_id_filter(self.filter_edit.text())
        except ValueError as exc:
            self.statusBar().showMessage(f"CAN ID 필터 오류: {exc}")
            return

        can_id = message.arbitration_id
        if id_filter is not None and can_id not in id_filter:
            return

        data = bytes(message.data)
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        decoded = ""
        if not message.is_extended_id and not message.is_remote_frame and not message.is_error_frame:
            uds_payload = self.decoder.feed(can_id, data)
            if uds_payload is not None:
                decoded = decode_uds_payload(uds_payload)

        row = self.table.rowCount()
        if row >= self.MAX_ROWS:
            self.table.removeRow(0)
            row -= 1
        self.table.insertRow(row)
        values = (
            timestamp,
            f"{can_id:08X}" if message.is_extended_id else f"{can_id:03X}",
            str(message.dlc),
            data.hex(" ").upper(),
            decoded,
        )
        for column, value in enumerate(values):
            self.table.setItem(row, column, QTableWidgetItem(value))
        self.table.scrollToBottom()
        self.statusBar().showMessage(f"수신 중 — {self.table.rowCount()}개 프레임 표시")

    def clear_table(self):
        self.table.setRowCount(0)
        self.decoder.reset()

    def export_csv(self):
        if self.table.rowCount() == 0:
            QMessageBox.information(self, "저장할 데이터 없음", "먼저 CAN 프레임을 수신하세요.")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "CSV 저장", "can_capture.csv", "CSV 파일 (*.csv)"
        )
        if not path:
            return

        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(
                    [self.table.horizontalHeaderItem(i).text() for i in range(self.table.columnCount())]
                )
                for row in range(self.table.rowCount()):
                    writer.writerow(
                        [
                            self.table.item(row, column).text()
                            if self.table.item(row, column) is not None
                            else ""
                            for column in range(self.table.columnCount())
                        ]
                    )
        except OSError as exc:
            QMessageBox.critical(self, "CSV 저장 실패", str(exc))
            return
        self.statusBar().showMessage(f"CSV 저장 완료: {path}")

    def closeEvent(self, event):
        if self.listener is not None and self.listener.isRunning():
            self.listener.stop()
            if not self.listener.wait(2000):
                QMessageBox.warning(self, "종료 대기", "CAN 수신 스레드가 아직 종료되지 않았습니다.")
                event.ignore()
                return
        event.accept()


def main():
    app = QApplication(sys.argv)
    window = CanAnalyzerWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())