import json, secrets, string, base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from pathlib import Path
from getpass import getpass

SALT_LEN=16
ITERATIONS=100_000
KDF_LEN=32

PAGRIND_DIR = Path(__file__).parent

PAGRINDINIS_FAILAS= PAGRIND_DIR/"pagrindinis slaptažodis.json"
VAULT_FILE= PAGRIND_DIR/"slaptažodžio db.json"

def derive_funkcija(slaptažodis: bytes, salt: bytes, ITERATIONS:int =ITERATIONS, length: int=KDF_LEN ) -> bytes:
     KDF= PBKDF2HMAC(
          algorithm=hashes.SHA256(),
          salt=salt,
          length=length,
          iterations=ITERATIONS
     )
     return KDF.derive(slaptažodis)

def setup_pagrindini_slaptažodi():
    print("Sukurti nauja pagrindini šios programos slaptažodi \n")
    while True:
        s1= getpass("Iveskite norima pagrindini slaptažodi\n").encode()
        s2= getpass("Pakartok slaptažodi\n").encode()
        if s1 != s2:
            print("nesutampa slaptažodžiai")
            continue
        elif len(s1)<= 10:
            print("Slaptažodis turi turėti daugiau nei 10 simboliu ")
            continue
        break
    salt = secrets.token_bytes(SALT_LEN)
    derived = derive_funkcija(s1, salt)
    master_data = {
        "raktas": derived.hex(),

        "druska": salt.hex(),

        "iterations": ITERATIONS,
    }
    PAGRINDINIS_FAILAS.write_text(json.dumps(master_data, indent=2))
    print("Pagrindinis slaptažodis išsaugotas.\n")

def password_darymas():
        alphabet = string.ascii_letters + string.digits + string.punctuation
        while True:
            slapt = str(''.join(secrets.choice(alphabet) for i in range(20)))
            if (any(c.islower() for c in slapt)
                    and any(c.isupper() for c in slapt)
                    and any(c.isdigit() for c in slapt)
                    and any(c in string.punctuation for c in slapt)):
                return slapt
            
def išsaugoti(fernet, slaptažodis:str):
    listas=[]
    if VAULT_FILE.exists():
         try:
             listas = json.loads(VAULT_FILE.read_text())
          except:
               listas= []

    token = fernet.encrypt(slaptažodis.encode()) 
    token_b64 = base64.urlsafe_b64encode(token).decode()
    kam_naudos= input("Kam bus naudojamas šis paswordas: \n")
    kuris_gmailas= input('kuriam gmailui jis priklausys: \n')
    postas={
         "nauda": kam_naudos,

         "gmail": kuris_gmailas,

         "enkripted slaptažodis": token_b64
    }
    listas.append(postas)
    with open("slaptažodžio db.json", "w") as i:
         json.dump(i,listas, indent=4)
    print("išsaugota")

def prisijungimo_patikrinimas(slaptažodis: bytes, salt: bytes, derive_hex: str, iterations: int = ITERATIONS):
    tikrinimo_bitai=bytes.fromhex(derive_hex)
    KDF= PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    salt=salt,
    length=len(tikrinimo_bitai),
    iterations=iterations
)
    try:
        KDF.verify(slaptažodis,tikrinimo_bitai)
        return True
    except :
        return False

def load_pagrindini():
    j = json.loads(PAGRINDINIS_FAILAS.read_text())
    salt = bytes.fromhex(j["druska"])
    derived_hex = j["raktas"]
    iterations = j.get("iterations", ITERATIONS)
    return salt, derived_hex, iterations

def fernet_raktas(slaptažodis:bytes, salt):
    derive= derive_funkcija(slaptažodis,salt)
    fernet_raktas = base64.b64encode(derive)

    return Fernet(fernet_raktas)

def iejimas():

    if not PAGRINDINIS_FAILAS.exists():
        setup_pagrindini_slaptažodi()
    
    salt, derive_hex, iterations= load_pagrindini()
    patikrinimo_slaptažosdis= input("Įveskite pagrindini slaptažodi:").encode()
    if not prisijungimo_patikrinimas(patikrinimo_slaptažosdis, salt, derive_hex, iterations):
        print("Neteisingas slaptažodis")
        return None
    
    return fernet_raktas(patikrinimo_slaptažosdis,salt)

def main():
    fernet= iejimas()
    if fernet== None:
        return
    while True:
        Komanda=input("Komanda: [s]laptažodžios kurimas ir išsaugojimas; [v]oltas; [b]aikti.: ").strip().lower()
        if Komanda == "s":
            while True:
                password=password_darymas()
                slapt_išsaugojimas= input(f"sugeneruotas slaptažodis {password} . Ar nori jį išsaugoti? (t/n): ").lower().startswith("t")
                if slapt_išsaugojimas:
                    išsaugoti(fernet,password)
                    break
                else: continue
        elif Komanda == "v":
            pass
        elif Komanda== "b":
            break
    print("Viso geriausio")

if __name__=="__main__":

     main()
