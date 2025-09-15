import json, secrets, string, base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from pathlib import Path

listas=[]
password=''

PAGRINDINIS= Path("pagrindinis slaptažodis.json")
VALT= Path("slaptažodžio db.json")

def iejimas():

    try:

        with open("pagrindinis slaptažodis.json", "r") as f:
            data = json.load(f)

        spėjiams= input("Įveskite teisinga prisijungimo slaptažodi")

        raktas= data["raktas"]
        druska= data["druska"]

        kdf= PBKDF2HMAC(
            algorithm=hashes.SHA3_512(),
            length=32,
            iterations=100000,
            salt=druska
        )

        try:
             kdf.verify(spėjiams, raktas)

        except:
             print("Ne tas kodas")
    
    except FileNotFoundError:

        pagrindinis_slaptažodis= input("Įveskite slaptažodi: ").encode()

        login_salt= secrets.token_bytes(16)

        kdf= PBKDF2HMAC(
            algorithm=hashes.SHA3_512(),
            length=35,
            iterations=100000,
            salt=login_salt
        )

        gaunamas_raktas=kdf.derive(pagrindinis_slaptažodis)
        print(gaunamas_raktas.hex())

        postas={
            "raktas": gaunamas_raktas.hex(),

            "druska": login_salt.hex()
        }
        listas.append(postas)
        with open("pagrindinis slaptažodis.json", "a")as f:
            json.dump(listas, indent=4)
        print("išsaugota")

def password_darymas():
        alphabet = string.ascii_letters + string.digits + string.punctuation
        while True:
            slapt = str(''.join(secrets.choice(alphabet) for i in range(20)))
            if (any(c.islower() for c in slapt)
                    and any(c.isupper() for c in slapt)
                    and any(c.isdigit() for c in slapt)
                    and any(c in string.punctuation for c in slapt)):
                return slapt

def išsaugoti(slaptažodis):
    key= Fernet.generate_key()
    f=Fernet(key)
    encripted_passwordas= f.encrypt(data=slaptažodis)
    kam_naudos= input("Kam bus naudojamas šis paswordas: ")
    kuris_gmailas= input('kuriam gmailui jis priklausys: ')
    postas={
         "Kam bus naudojamas": kam_naudos,

         "Kuriam gmailui priklausys": kuris_gmailas,

         "enkripted slaptažodis": encripted_passwordas.hex(),
    }
    listas.append(postas)
    with open("slaptažodžio db.json", "a"):
         json.dump(listas, indent=4)
    print("išsaugota")
         


def main():
    pasirinkimas= input("Ką nori, ar sukurti ar atrasti password'a: ").strip().lower()

    if str(pasirinkimas)== "sukurti":
        slaptažodis=password_darymas()
        print(f"Sukurtas slaptažodis {slaptažodis}")
        išsaugoti(slaptažodis)
        
    elif str(pasirinkimas) == "surasti":
        iejimas()

    else:
            print("Nėra tokios komandos")


if __name__ == "__main__":
     main()