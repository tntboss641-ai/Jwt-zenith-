# JWT API By MeRoKiNg
from flask import Flask, request, jsonify
from datetime import datetime
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import urllib3
import threading
import queue
import time
from functools import wraps
import logging
from werkzeug.serving import WSGIRequestHandler

MAX_WORKERS = 50  
REQUEST_TIMEOUT = 10  
RATE_LIMIT_WINDOW = 60  
RATE_LIMIT_MAX = 100 

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
app = Flask(__name__)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


task_queue = queue.Queue()
result_cache = {}  
cache_lock = threading.Lock()

ENCRYPTION_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
ENCRYPTION_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
TEMPLATE_DATA = bytes.fromhex('1a13323032362d30312d31342031313a35383a3037220966726565206669726528013a07312e3132302e30423a416e64726f6964204f532039202f204150492d32382028505133422e3139303830312e31303130313834362f47393635305a48553241524336294a0848616e6468656c645207566572697a6f6e5a045749464960800f68b80872033238307a2141524d3634204650204153494d442041455320564d48207c2032383635207c20348001bb178a010f416472656e6f2028544d29203634309201134f70656e474c20455320332e312076312e34369a012b476f6f676c657c33346137646364662d613764352d346362362d386437652d336230653434386130633537a2010d3232332e3139312e35312e3839aa0102656eb201203433303632343537393364653836646134323561353263616164663231656564ba010134c2010848616e6468656c64ca010430374051ea014034653739616666653331343134393031353434656161626562633437303537333866653638336139326464346335656533646233333636326232653936363466f00101ca0207566572697a6f6ed2020457494649ca03203734323862323533646566633136343031386336303461316562626665626466e0038b9b02e803e7f401f003d713f803bf058004b2c301880484d0019004e0810298048b9b02c80403d2043f2f646174612f6170702f636f6d2e6474732e667265656669726574682d59504b4d386a484577414a6c68706d68446876354d513d3d2f6c69622f61726d3634e00401ea045f35623839326161616264363838653537316636383830353331313861313632627c2f646174612f6170702f636f6d2e6474732e667265656669726574682d59504b4d386a484577414a6c68706d68446876354d513d3d2f626173652e61706bf00403f804028a050236349a050a32303139313138363935b205094f70656e474c455332b805ff7fc00504ca0530467751565467555058315561556c6c4444776357435242705741554f556773764131736e576c42614f316b4659673d3de005fc69ea0507616e64726f6964f2055c4b71734854796d77352f354742323359476e6955594e322f71343747415472713765466552617466304e6b774c4b454d5130504b35424b456b37326450666c4178556c454269723656746579383358714635393371736c386877593df805b9db068806019006019a060134a2060134')

request_counts = {}
last_reset_time = time.time()

def reset_rate_limits():
    global last_reset_time, request_counts
    current_time = time.time()
    if current_time - last_reset_time > RATE_LIMIT_WINDOW:
        request_counts = {}
        last_reset_time = current_time
    threading.Timer(RATE_LIMIT_WINDOW, reset_rate_limits).start()

reset_rate_limits() 

def rate_limited(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        client_ip = request.remote_addr
        reset_rate_limits()  
        
        with cache_lock:
            request_counts[client_ip] = request_counts.get(client_ip, 0) + 1
            if request_counts[client_ip] > RATE_LIMIT_MAX:
                return jsonify({
                    "status": "error",
                    "message": "Rate limit exceeded. Please try again later."
                }), 429
        return f(*args, **kwargs)
    return decorated_function

def encrypt_api(plain_text):
    try:
        plain_text = bytes.fromhex(plain_text)
        cipher = AES.new(ENCRYPTION_KEY, AES.MODE_CBC, ENCRYPTION_IV)
        cipher_text = cipher.encrypt(pad(plain_text, AES.block_size))
        return cipher_text.hex()
    except Exception as e:
        logger.error(f"Encryption error: {str(e)}")
        raise

def worker():
    while True:
        try:
            task = task_queue.get()
            if task is None:
                break
            uid, password, callback = task
            try:
                result = generate_token(uid, password)
                callback(result)
            except Exception as e:
                logger.error(f"Worker error for UID {uid}: {str(e)}")
                callback({"status": "error", "message": str(e)})
            finally:
                task_queue.task_done()
        except Exception as e:
            logger.error(f"Worker thread error: {str(e)}")


for i in range(MAX_WORKERS):
    t = threading.Thread(target=worker)
    t.daemon = True
    t.start()

def generate_token(uid, password):
    cache_key = f"{uid}:{password}"
    
    with cache_lock:
        if cache_key in result_cache:
            return result_cache[cache_key]
    

    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)',
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    data = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": "",
        "client_id": "100067",
    }
    
    try:
        response = requests.post(url, headers=headers, data=data, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        data = response.json()
        
        if "access_token" not in data or "open_id" not in data:
            error_msg = f"Missing keys in Garena response: {data}"
            logger.error(error_msg)
            return {"status": "error", "message": error_msg}
        

        NEW_ACCESS_TOKEN = data['access_token']
        NEW_OPEN_ID = data['open_id']
        OLD_ACCESS_TOKEN = "4e79affe31414901544eaabebc4705738fe683a92dd4c5ee3db33662b2e9664f"
        OLD_OPEN_ID = "4306245793de86da425a52caadf21eed"
        

        modified_data = TEMPLATE_DATA.replace(OLD_OPEN_ID.encode(), NEW_OPEN_ID.encode())
        modified_data = modified_data.replace(OLD_ACCESS_TOKEN.encode(), NEW_ACCESS_TOKEN.encode())
        encrypted_payload = encrypt_api(modified_data.hex())
        

        headers = {
            'X-Unity-Version': '2018.4.11f1',
            'ReleaseVersion': 'OB52',
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-GA': 'v1 1',
            'Authorization': 'Bearer eyJhbGciOiJIUzI1NiIsInN2ciI6IjEiLCJ0eXAiOiJKV1QifQ.eyJhY2NvdW50X2lkIjo5MjgwODkyMDE4LCJuaWNrbmFtZSI6IkJZVEV2R3QwIiwibm90aV9yZWdpb24iOiJNRSIsImxvY2tfcmVnaW9uIjoiTUUiLCJleHRlcm5hbF9pZCI6ImYzNGQyMjg0ZWJkYmFkNTkzNWJjOGI1NTZjMjY0ZmMwIiwiZXh0ZXJuYWxfdHlwZSI6NCwicGxhdF9pZCI6MCwiY2xpZW50X3ZlcnNpb24iOiIxLjEwNS41IiwiZW11bGF0b3Jfc2NvcmUiOjAsImlzX2VtdWxhdG9yIjpmYWxzZSwiY291bnRyeV9jb2RlIjoiRUciLCJleHRlcm5hbF91aWQiOjMyMzQ1NDE1OTEsInJlZ19hdmF0YXIiOjEwMjAwMDAwNSwic291cmNlIjoyLCJsb2NrX3JlZ2lvbl90aW1lIjoxNzE0NjYyMzcyLCJjbGllbnRfdHlwZSI6MSwic2lnbmF0dXJlX21kNSI6IiIsInVzaW5nX3ZlcnNpb24iOjEsInJlbGVhc2VfY2hhbm5lbCI6ImlvcyIsInJlbGVhc2VfdmVyc2lvbiI6Ik9CNDUiLCJleHAiOjE3MjIwNTkxMjF9.yYQZX0GeBMeBtMLhyCjSV0Q3e0jAqhnMZd3XOs6Ldk4',
            'Content-Length': '928',
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)',
            'Host': 'clientbp.ggwhitehawk.com',
            'Connection': 'Keep-Alive',
            'Accept-Encoding': 'gzip'
        }
        
        response = requests.post(
            "https://loginbp.ggwhitehawk.com/MajorLogin",
            headers=headers,
            data=bytes.fromhex(encrypted_payload),
            verify=False,
            timeout=REQUEST_TIMEOUT
        )
        response.raise_for_status()
        
        if len(response.text) < 10:
            error_msg = "Invalid response from MajorLogin"
            logger.error(error_msg)
            return {"status": "error", "message": error_msg}
        

        BASE64_TOKEN = response.text[response.text.find("eyJhbGciOiJIUzI1NiIsInN2ciI6IjEiLCJ0eXAiOiJKV1QifQ"):-1]
        second_dot_index = BASE64_TOKEN.find(".", BASE64_TOKEN.find(".") + 1)
        BASE64_TOKEN = BASE64_TOKEN[:second_dot_index + 44]
        
        result = {"status": "success", "token": BASE64_TOKEN}
        
        with cache_lock:
            result_cache[cache_key] = result

            if len(result_cache) > 1000:
                result_cache.clear()
        
        return result
        
    except requests.exceptions.RequestException as e:
        error_msg = f"Request error: {str(e)}"
        logger.error(error_msg)
        return {"status": "error", "message": error_msg}
    except Exception as e:
        error_msg = f"Unexpected error: {str(e)}"
        logger.error(error_msg)
        return {"status": "error", "message": error_msg}

@app.route('/get', methods=['GET'])
@rate_limited
def check_token():
    uid = request.args.get('uid')
    password = request.args.get('password')
    
    if not uid or not password:
        return jsonify({
            "status": "error",
            "message": "Both uid and password parameters are required"
        }), 400

    result_queue = queue.Queue()
    
    def callback(result):
        result_queue.put(result)
    
    task_queue.put((uid, password, callback))
    
    try:
        result = result_queue.get(timeout=REQUEST_TIMEOUT)
        return jsonify(result)
    except queue.Empty:
        return jsonify({
            "status": "error",
            "message": "Request timed out"
        }), 504

if __name__ == '__main__':

    WSGIRequestHandler.protocol_version = "HTTP/1.1"
    app.run(host='0.0.0.0', port=5000, threaded=True)