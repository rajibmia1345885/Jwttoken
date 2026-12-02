import os
import time
import httpx
import json
from flask import Flask, request, jsonify
from flask_cors import CORS
from google.protobuf import json_format, message
from google.protobuf.message import Message
from Crypto.Cipher import AES
import base64
import FreeFire_pb2

# === Settings ===
MAIN_KEY = base64.b64decode('WWcmdGMlREV1aDYlWmNeOA==')
MAIN_IV = base64.b64decode('Nm95WkRyMjJFM3ljaGpNJQ==')
RELEASEVERSION = "OB55"
USERAGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
LOGIN_URL = "https://loginbp.ppmainecoonghj.com/"

# === Flask App Setup ===
app = Flask(__name__)
CORS(app)

# === Helper Functions ===
def pad(text: bytes) -> bytes:
    padding_length = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([padding_length] * padding_length)

def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    aes = AES.new(key, AES.MODE_CBC, iv)
    return aes.encrypt(pad(plaintext))

def decode_protobuf(encoded_data: bytes, message_type: message.Message) -> message.Message:
    instance = message_type()
    instance.ParseFromString(encoded_data)
    return instance

def json_to_proto(json_data: str, proto_message: Message) -> bytes:
    json_format.ParseDict(json.loads(json_data), proto_message)
    return proto_message.SerializeToString()

def get_access_token(account: str):
    url = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
    payload = account + "&response_type=token&client_type=2&client_secret=2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3&client_id=100067"
    headers = {
        'User-Agent': USERAGENT,
        'Connection': "Keep-Alive",
        'Accept-Encoding': "gzip",
        'Content-Type': "application/x-www-form-urlencoded"
    }
    with httpx.Client() as client:
        resp = client.post(url, data=payload, headers=headers)
        data = resp.json()
        return data.get("access_token", "0"), data.get("open_id", "0")

def find_protobuf_start(data: bytes) -> int:
    # Jodi response JSON hoy, protobuf start khojar dorkar nai
    if data.startswith(b'{') or data.startswith(b'['):
        return -1

    # Method 1: Dynamic region check (IND, BD, PK, SG, etc.)
    for i in range(1, len(data) - 4):
        if data[i] == 0x12:  # Field 2 (string) = Region
            length = data[i+1]
            if 2 <= length <= 4:
                reg = data[i+2:i+2+length]
                if reg.isalpha() and reg.isupper():
                    for j in range(i - 1, max(i - 20, -1), -1):
                        if data[j] == 0x08:  # Field 1 = Account ID
                            return j

    # Method 2: JWT token marker
    jwt_marker = data.find(b'B\xe7\x05eyJ')
    if jwt_marker != -1:
        for i in range(jwt_marker - 1, max(jwt_marker - 200, -1), -1):
            if data[i] == 0x08:
                return i

    # Method 3: Fallback
    return data.find(b'\x08')

def generate_jwt_token(uid: str, password: str):
    account = f"uid={uid}&password={password}"

    # Step 1: Access Token + Open ID
    token_val, open_id = get_access_token(account)

    if token_val == "0" or open_id == "0":
        raise Exception("Invalid UID or Password — access token not received")

    # Step 2: MajorLogin
    body = json.dumps({
        "open_id": open_id,
        "open_id_type": "4",
        "login_token": token_val,
        "orign_platform_type": "4"
    })

    proto_bytes = json_to_proto(body, FreeFire_pb2.LoginReq())
    payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)

    url = f"{LOGIN_URL}MajorLogin"
    headers = {
        'User-Agent': USERAGENT,
        'Accept': "*/*",
        'Accept-Encoding': "deflate, gzip",
        'X-Ga-Sv': "1789534056",
        'Authorization': "Bearer",
        'X-Ga': "v1 1",
        'Releaseversion': RELEASEVERSION,
        'Content-Type': "application/x-www-form-urlencoded",
        'X-Unity-Version': "2018.4.12f1",
        'PlAy_VeR': "1.132.1",
        'Ob_VeR': RELEASEVERSION
    }

    with httpx.Client() as client:
        resp = client.post(url, data=payload, headers=headers)
        
        # Check if Garena returned a JSON error (like IP block or expired token)
        if resp.content.startswith(b'{'):
            raise Exception(f"Garena Error (JSON): {resp.text}")

        start_idx = find_protobuf_start(resp.content)

        if start_idx == -1:
            raise Exception(f"Protobuf start not found. Raw Hex: {resp.content[:50].hex()}")

        proto_data = resp.content[start_idx:]
        
        try:
            msg = json.loads(json_format.MessageToJson(
                decode_protobuf(proto_data, FreeFire_pb2.LoginRes)
            ))
        except Exception as parse_err:
            # Print the hex to see what's actually being parsed
            raise Exception(f"Failed to parse LoginRes. Hex: {proto_data[:50].hex()}. Err: {str(parse_err)}")

        # === Final Response ===
        response_data = {
            "account_Id": msg.get("accountId", ""),
            "agoraEnvironment": msg.get("agoraEnvironment", "live"),
            "ipRegion": msg.get("ipRegion", ""),
            "lockRegion": msg.get("lockRegion", ""),
            "region": msg.get("notiRegion", ""),
            "serverUrl": msg.get("serverUrl", ""),
            "token": f"{msg.get('token', '')}",
            "access_token": token_val,
            "open_id": open_id
        }

        return response_data

# === Flask Routes ===
@app.route('/token', methods=['GET'])
def get_jwt_token():
    uid = request.args.get('uid')
    password = request.args.get('password')

    if not uid or not password:
        return jsonify({"error": "Both uid and password parameters are required"}), 400

    try:
        token_data = generate_jwt_token(uid, password)
        return jsonify(token_data), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/oauth', methods=['GET'])
def get_oauth_only():
    uid = request.args.get('uid')
    password = request.args.get('password')

    if not uid or not password:
        return jsonify({"error": "Both uid and password parameters are required"}), 400

    try:
        account = f"uid={uid}&password={password}"
        access_token, open_id = get_access_token(account)
        
        if access_token == "0" or open_id == "0":
            return jsonify({"error": "Invalid UID or Password — access token not received"}), 401
            
        return jsonify({
            "status": "success",
            "uid": uid,
            "access_token": access_token,
            "open_id": open_id
        }), 200
    except Exception as e:
        return jsonify({"error": f"Failed: {str(e)}"}), 500


if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port, debug=False, threaded=True)
