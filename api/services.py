"""
Core business logic and external service integrations
"""

import asyncio
import requests
import json
import hashlib
import time
import logging
from typing import Tuple, Dict, Any
from config import SIMIT_CONFIG

logger = logging.getLogger(__name__)

class CaptchaService:
    """Service for handling CAPTCHA challenges and solutions"""
    
    def __init__(self):
        self.api_url = SIMIT_CONFIG["captcha_api_url"]
        self.consulta_url = SIMIT_CONFIG["consulta_url"]
        self.headers = SIMIT_CONFIG["headers"]
    
    def is_prime(self, n: int) -> bool:
        """Check if a number is prime"""
        if n < 2:
            return False
        if n == 2:
            return True
        if n % 2 == 0:
            return False
        for i in range(3, int(n ** 0.5) + 1, 2):
            if n % i == 0:
                return False
        return True
    
    def sha256_hash(self, obj: Dict[str, Any]) -> str:
        """Generate SHA256 hash of JSON object"""
        json_str = json.dumps(obj, separators=(",", ":"))
        return hashlib.sha256(json_str.encode("utf-8")).hexdigest()
    
    def find_nonce(self, question: str, timestamp: int) -> Tuple[int, Dict[str, Any], str]:
		
        nonce = 2
        
        logger.info(f"🔎 Starting nonce calculation for question: {question}")

        verify_obj = {
            "question": question,
            "time": timestamp,
            "nonce": nonce
        }

        current_hash = self.sha256_hash(verify_obj)

        # Loop until hash starts with "0000" AND nonce is prime
        while not current_hash.startswith("0000") or not self.is_prime(nonce):
            nonce += 1
            verify_obj["nonce"] = nonce
            current_hash = self.sha256_hash(verify_obj)

        return nonce, verify_obj, current_hash
    
    def fetch_captcha_challenge(self) -> Tuple[str, int]:
        """Fetch CAPTCHA challenge from SIMIT API"""
        logger.info("🌐 Fetching CAPTCHA challenge from SIMIT API...")
        
        headers_for_captcha = {
            "Origin": "https://www.fcm.org.co",
            "Referer": "https://www.fcm.org.co/simit/#/estado-cuenta",
            "User-Agent": self.headers["User-Agent"],
            "Accept": "*/*"
        }
        
        files = {"endpoint": (None, "question")}
        
        try:
            response = requests.post(
                self.api_url, 
                headers=headers_for_captcha, 
                files=files,
                timeout=30
            )
            response.raise_for_status()
            
            data = response.json()
            logger.info(f"📡 CAPTCHA API response: {data}")
            
            if data.get("error") is False and "data" in data:
                question = data["data"]["question"]
                timestamp = int(time.time())
                logger.info(f"🧩 Received question: {question}")
                logger.info(f"🕒 Using timestamp: {timestamp}")
                return question, timestamp
            else:
                raise RuntimeError(f"Failed to fetch captcha challenge: {data}")
                
        except requests.exceptions.RequestException as e:
            logger.error(f"❌ Network error fetching CAPTCHA: {e}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"❌ JSON decode error: {e}")
            raise
        except Exception as e:
            logger.error(f"❌ Unexpected error fetching CAPTCHA: {e}")
            raise

class SimitService:
    """Service for SIMIT estado de cuenta queries"""
    
    def __init__(self):
        self.captcha_service = CaptchaService()
        self.consulta_url = SIMIT_CONFIG["consulta_url"]
        self.headers = SIMIT_CONFIG["headers"]
    
    async def query_document(self, document_number: str) -> Dict[str, Any]:
        """Query SIMIT for document estado de cuenta with automatic retries"""
        

        
        max_retries = 3
        
        for attempt in range(max_retries):
            try:
                logger.info(f"🚀 Starting SIMIT query for document: {document_number} (attempt {attempt + 1}/{max_retries})")
                
                # Step 1: Fetch CAPTCHA challenge
                question, timestamp = self.captcha_service.fetch_captcha_challenge()
                
                # Step 2: Solve CAPTCHA
                nonce, payload, hash_val = self.captcha_service.find_nonce(question, timestamp)
                
                # Step 3: Prepare consulta payload
                consulta_payload = {
                    "filtro": document_number,
                    "reCaptchaDTO": {
                        "response": json.dumps([payload]),
                        "consumidor": "1"
                    }
                }
                
                logger.info(f"📦 Sending consulta request for document: {document_number}")
                logger.info(f"🔐 Using CAPTCHA solution with nonce: {nonce}")
                
                # Step 4: Send consulta request
                response = requests.post(
                    self.consulta_url,
                    headers=self.headers,
                    json=consulta_payload,
                    timeout=30
                )
                
                logger.info(f"📡 SIMIT API response status: {response.status_code}")
                
                if response.ok:
                    try:
                        data = response.json()
                        logger.info("✅ Successfully retrieved SIMIT data")
                        return {
                            "success": True,
                            "document_number": document_number,
                            "data": data,
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "captcha_solved": True
                        }
                    except json.JSONDecodeError as e:
                        logger.error(f"❌ Failed to decode JSON response: {e}")
                        logger.error(f"📄 Raw response: {response.text}")
                        return {
                            "success": False,
                            "document_number": document_number,
                            "error_message": f"Invalid JSON response from SIMIT API: {e}",
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "captcha_solved": True
                        }
                else:
                    logger.error(f"❌ SIMIT API error: {response.status_code}")
                    logger.error(f"📄 Error response: {response.text}")
                    return {
                        "success": False,
                        "document_number": document_number,
                        "error_message": f"SIMIT API error: {response.status_code} - {response.text}",
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "captcha_solved": True
                    }
                    
            except Exception as e:
                logger.error(f"❌ Error during SIMIT query (attempt {attempt + 1}): {str(e)}")
                
                if attempt < max_retries - 1:
                    wait_time = (attempt + 1) * 2  # Progressive backoff: 2, 4, 6 seconds
                    logger.info(f"⏳ Retrying in {wait_time} seconds...")
                    await asyncio.sleep(wait_time)
                else:
                    logger.error(f"❌ All {max_retries} attempts failed for document: {document_number}")
                    
                    # Personalizar mensaje de error según el tipo de error
                    error_str = str(e)
                    if "CAPTCHA solving timeout" in error_str or "unable to find valid nonce" in error_str:
                        user_message = "El sistema está experimentando alta demanda. Por favor, intenta nuevamente en unos minutos."
                    elif "Network" in error_str or "Connection" in error_str:
                        user_message = "Problema de conexión con el servidor. Verifica tu conexión a internet e intenta nuevamente."
                    elif "Invalid document" in error_str:
                        user_message = "El número de documento ingresado no es válido. Verifica que sea correcto."
                    else:
                        user_message = "Error temporal en el servicio. Por favor, intenta nuevamente más tarde."
                    
                    return {
                        "success": False,
                        "document_number": document_number,
                        "error_message": user_message,
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "captcha_solved": False
                    }
        
        # Fallback return (should never be reached)
        return {
            "success": False,
            "document_number": document_number,
            "error_message": "Unexpected error - no return path taken",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "captcha_solved": False
        }
