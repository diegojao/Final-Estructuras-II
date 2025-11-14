from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import sys

def fnv1_hash(texto):
    h = 2166136261
    for c in texto.encode():
        h = h * 16777619
        h = h ^ c
        h = h & 0xffffffff
    return h

def rle_compress(t):
    if not t:
        return ""
    res = []
    c = 1
    for i in range(1, len(t)):
        if t[i] == t[i-1]:
            c += 1
        else:
            res.append(t[i-1] + str(c))
            c = 1
    res.append(t[-1] + str(c))
    return "".join(res)

def rle_decompress(t):
    if not t:
        return ""
    r = ""
    ch = ""
    num = ""
    for c in t:
        if c.isdigit():
            num += c
        else:
            if ch:
                r += ch * int(num)
                num = ""
            ch = c
    r += ch * int(num)
    return r

def generar_claves():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    return priv, pub

def firmar_hash(priv, hv):
    b = hv.to_bytes(4, byteorder="big")
    return priv.sign(b, padding.PKCS1v15(), hashes.SHA256())

def verificar(pub, firma, hv):
    b = hv.to_bytes(4, byteorder="big")
    try:
        pub.verify(firma, b, padding.PKCS1v15(), hashes.SHA256())
        return True
    except:
        return False

mensaje = ""
hash_val = None
mensaje_comp = ""
priv = None
pub = None
firma = None

enviado_msg = None
enviado_firma = None
enviado_pub = None

def menu():
    print("\n--- MENÚ ---")
    print("1. Ingresar mensaje")
    print("2. Calcular hash FNV-1")
    print("3. Comprimir mensaje")
    print("4. Firmar el hash con la clave privada RSA")
    print("5. Simular envío (mensaje comprimido + firma + clave pública)")
    print("6. Descomprimir y verificar firma (clave pública)")
    print("7. Mostrar si el mensaje es auténtico o alterado")
    print("8. Salir")

while True:
    menu()
    op = input("Opción: ")

    if op == "1":
        mensaje = input("Ingrese mensaje: ")
        print("Mensaje ingresado:", mensaje)

    elif op == "2":
        if not mensaje:
            print("No hay mensaje")
        else:
            hash_val = fnv1_hash(mensaje)
            print("Hash FNV-1 generado:", hash_val)

    elif op == "3":
        if not mensaje:
            print("No hay mensaje")
        else:
            mensaje_comp = rle_compress(mensaje)
            print("Mensaje comprimido:", mensaje_comp)
            print("Tamaño original:", len(mensaje))
            print("Tamaño comprimido:", len(mensaje_comp))

    elif op == "4":
        if hash_val is None:
            print("Primero calcule el hash")
        else:
            priv, pub = generar_claves()
            firma = firmar_hash(priv, hash_val)
            print("\nCLAVE PRIVADA:")
            print(priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ).decode())
            print("CLAVE PÚBLICA:")
            print(pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode())
            print("FIRMA DIGITAL (bytes):", firma)

    elif op == "5":
        if not mensaje_comp or firma is None or pub is None:
            print("Debe completar pasos anteriores")
        else:
            enviado_msg = mensaje_comp
            enviado_firma = firma
            enviado_pub = pub
            print("\n--- ENVÍO SIMULADO ---")
            print("Mensaje comprimido enviado:", enviado_msg)
            print("Firma enviada:", enviado_firma)
            print("Clave pública enviada:")
            print(enviado_pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode())

    elif op == "6":
        if enviado_msg is None:
            print("Nada ha sido enviado")
        else:
            recibido = rle_decompress(enviado_msg)
            h = fnv1_hash(recibido)
            print("\n--- DESCOMPRESIÓN Y VERIFICACIÓN ---")
            print("Mensaje recibido descomprimido:", recibido)
            print("Hash recalculado:", h)
            if verificar(enviado_pub, enviado_firma, h):
                print("Firma válida")
            else:
                print("Firma NO válida")

    elif op == "7":
        if enviado_msg is None:
            print("Nada ha sido enviado")
        else:
            recibido = rle_decompress(enviado_msg)
            h = fnv1_hash(recibido)
            print("\n--- AUTENTICIDAD ---")
            if verificar(enviado_pub, enviado_firma, h):
                print("Mensaje auténtico y no modificado")
            else:
                print("Mensaje alterado o firma inválida")

    elif op == "8":
        sys.exit()
