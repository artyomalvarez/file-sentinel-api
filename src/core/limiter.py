from slowapi import Limiter
from slowapi.util import get_remote_address

# Instancia compartida del Rate Limiter por dirección IP
limiter = Limiter(key_func=get_remote_address)
