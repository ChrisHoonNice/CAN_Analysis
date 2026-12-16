import time


SERVICE_NAMES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier",
    0x31: "RoutineControl",
    0x3E: "TesterPresent",
    0x85: "ControlDTCSetting",
}

NEGATIVE_RESPONSE_CODES = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceedNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x78: "responsePending",
}


def decode_uds_payload(payload):
    if not payload:
        return "빈 UDS payload"

    service_id = payload[0]
    if service_id == 0x7F:
        if len(payload) < 3:
            return f"NegativeResponse: 잘못된 길이 ({payload.hex(' ').upper()})"
        requested_service = payload[1]
        nrc = payload[2]
        service_name = SERVICE_NAMES.get(requested_service, f"Service 0x{requested_service:02X}")
        nrc_name = NEGATIVE_RESPONSE_CODES.get(nrc, "알 수 없는 NRC")
        return (
            f"NegativeResponse: {service_name}, NRC 0x{nrc:02X} ({nrc_name}), "
            f"raw={payload.hex(' ').upper()}"
        )

    is_positive_response = service_id >= 0x40
    request_service_id = service_id - 0x40 if is_positive_response else service_id
    service_name = SERVICE_NAMES.get(request_service_id, f"Service 0x{request_service_id:02X}")
    response_kind = "positive response" if is_positive_response else "request"
    details = ""
    if is_positive_response and request_service_id == 0x22 and len(payload) >= 3:
        did = (payload[1] << 8) | payload[2]
        details = f" (DID 0x{did:04X})"
    elif is_positive_response and request_service_id == 0x10 and len(payload) >= 2:
        details = f" (session 0x{payload[1]:02X})"

    return f"{service_name} {response_kind}{details}, raw={payload.hex(' ').upper()}"


class IsoTpDecoder:
    def __init__(self, timeout=2.0):
        self.timeout = timeout
        self._sessions = {}

    def reset(self):
        self._sessions.clear()

    def feed(self, can_id, data, now=None):
        now = time.monotonic() if now is None else now
        self._expire(now)
        if not data:
            return None

        frame_type = data[0] >> 4
        if frame_type == 0:
            length = data[0] & 0x0F
            if length == 0 or length > len(data) - 1:
                return None
            return bytes(data[1 : 1 + length])

        if frame_type == 1:
            if len(data) < 2:
                return None
            total_length = ((data[0] & 0x0F) << 8) | data[1]
            if total_length == 0:
                return None
            if total_length <= len(data) - 2:
                return bytes(data[2 : 2 + total_length])
            self._sessions[can_id] = {
                "expected_length": total_length,
                "data": bytearray(data[2:]),
                "next_sequence": 1,
                "updated_at": now,
            }
            return None

        if frame_type == 2:
            session = self._sessions.get(can_id)
            if session is None or len(data) < 2:
                return None
            sequence = data[0] & 0x0F
            if sequence != session["next_sequence"]:
                self._sessions.pop(can_id, None)
                return None

            session["data"].extend(data[1:])
            session["next_sequence"] = (sequence + 1) & 0x0F
            session["updated_at"] = now
            expected_length = session["expected_length"]
            if len(session["data"]) >= expected_length:
                self._sessions.pop(can_id, None)
                return bytes(session["data"][:expected_length])
        return None

    def _expire(self, now):
        expired = [
            can_id
            for can_id, session in self._sessions.items()
            if now - session["updated_at"] > self.timeout
        ]
        for can_id in expired:
            self._sessions.pop(can_id, None)


def parse_can_id_filter(text):
    text = text.strip()
    if not text:
        return None

    parsed_ids = set()
    for value in text.split(","):
        value = value.strip()
        if value.lower().startswith("0x"):
            value = value[2:]
        if not value:
            raise ValueError("ID 목록에 빈 항목이 있습니다.")
        try:
            can_id = int(value, 16)
        except ValueError as exc:
            raise ValueError(f"'{value}'는 16진수 CAN ID가 아닙니다.") from exc
        if not 0 <= can_id <= 0x1FFFFFFF:
            raise ValueError(f"CAN ID 범위를 벗어났습니다: {value}")
        parsed_ids.add(can_id)
    return parsed_ids
