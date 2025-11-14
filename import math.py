import math
import random
import sys

# utiliza fnv1a 32 bits rle para compresion y firma rsa

# --------------------------------- fnv1a 32 bits ---------------------------------------------

def fnv1a_32(texto: str) -> int:
    # calcula el resumen fnv1a 32 bits del texto
    FNV_OFFSET = 2166136261
    FNV_PRIME = 16777619
    h = FNV_OFFSET
    for b in texto.encode('utf-8'):
        h = (h ^ b) & 0xffffffff
        h = (h * FNV_PRIME) & 0xffffffff
    return h

# ----------------------------------- rle unicode seguro ----------------------------------
# implementacion rle que trabaja por caracteres unicode
# cada unidad comprimida guarda 1 byte de conteo y 4 bytes del codigo


def rle_comprimir_unicode(texto: str) -> bytes:
    if not texto:
        return b""
    salida = bytearray()
    actual = texto[0]
    conteo = 1
    for c in texto[1:]:
        if c == actual and conteo < 255:
            conteo += 1
        else:
            salida.append(conteo)
            codigo = ord(actual)
            salida.extend(codigo.to_bytes(4, 'big'))
            actual = c
            conteo = 1
    salida.append(conteo)
    codigo = ord(actual)
    salida.extend(codigo.to_bytes(4, 'big'))
    return bytes(salida)


def rle_descomprimir_unicode(datos: bytes) -> str:
    if not datos:
        return ""
    salida = []
    i = 0
    n = len(datos)
    while i < n:
        conteo = datos[i]
        i += 1
        if i + 4 > n:
            raise ValueError("datos rle invalidos")
        codigo = int.from_bytes(datos[i:i+4], 'big')
        i += 4
        salida.append(chr(codigo) * conteo)
    return "".join(salida)


# --------------------------------------- rsa educativo sin librerias --------------------------------
def es_primo(n: int) -> bool:
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    r = int(math.isqrt(n))
    for i in range(3, r + 1, 2):
        if n % i == 0:
            return False
    return True


def generar_primo(bits_min: int = 32, bits_max: int = 40) -> int:
    # genera un primo con un tamaño de bits entre bits_min y bits_max
    while True:
        n = random.randrange(2**(bits_min-1), 2**bits_max)
        if es_primo(n):
            return n


def egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x, y = egcd(b % a, a)
    return g, y - (b // a) * x, x


def inv_mod(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("no existe inverso modular")
    return x % m


def rsa_generar_claves():
    # genera primos p y q y deriva claves
    p = generar_primo()
    q = generar_primo()
    while q == p:
        q = generar_primo()
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if math.gcd(e, phi) != 1:
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    d = inv_mod(e, phi)
    return (d, n), (e, n)


def rsa_firmar(hash_int: int, clave_privada: tuple) -> int:
    d, n = clave_privada
    # firmar tomando el entero hash mod n
    return pow(hash_int % n, d, n)


def rsa_verificar(hash_int: int, firma_int: int, clave_publica: tuple) -> bool:
    e, n = clave_publica
    ver = pow(firma_int, e, n)
    return ver == (hash_int % n)

# ----------------------------------------- estado de la aplicacion ----------------------------------------
mensaje = ""
hash_fnv1 = None
comprimido = None
clave_privada = None
clave_publica = None
firma = None
paquete_enviado = None


# --------------------------------------- utilidades de impresion -------------------------------------
def mostrar_hash(h: int):
    print(f"Hash fnv1a 32 bits hex 0x{h:08x}")
    print(f"Hash fnv1a 32 bits decimal {h}")


def mostrar_claves(priv: tuple, pub: tuple):
    d, n1 = priv
    e, n2 = pub
    print("clave privada d n")
    print(f"d {d}")
    print(f"n {n1}")
    print("clave publica e n")
    print(f"e {e}")
    print(f"n {n2}")


# ------------------------------------------ menu principal ---------------------------
def menu():
    while True:
        print("\nmenu principal")
        print("1 ingrese el mensaje")
        print("2 calcular el hash fnv1")
        print("3 comprimir el mensaje")
        print("4 firmar el hash con la clave privada rsa")
        print("5 simular envio mensaje comprimido firma clave publica")
        print("6 descomprimir y verificar firma clave publica")
        print("7 mostrar si el mensaje es autentico o alterado")
        print("0 salir")
        opcion = input("Seleccione una opcion: ").strip()

        if opcion == "1":
            ingresar_mensaje()
        elif opcion == "2":
            calcular_hash()
        elif opcion == "3":
            comprimir_mensaje()
        elif opcion == "4":
            firmar_hash()
        elif opcion == "5":
            simular_envio()
        elif opcion == "6":
            descomprimir_y_verificar()
        elif opcion == "7":
            mostrar_autenticidad()
        elif opcion == "0":
            print("saliendo")
            break
        else:
            print("opcion invalida")


# -------------------------------- acciones menu ----------------------------
def ingresar_mensaje():
    global mensaje, hash_fnv1, comprimido, firma, paquete_enviado
    print("ingrese el mensaje de texto")
    mensaje = input("> ")
    hash_fnv1 = None
    comprimido = None
    firma = None
    paquete_enviado = None
    print("mensaje almacenado")


def calcular_hash():
    global mensaje, hash_fnv1
    if mensaje == "":
        print("no hay mensaje ingrese primero el mensaje opcion 1")
        return
    hash_fnv1 = fnv1a_32(mensaje)
    mostrar_hash(hash_fnv1)


def comprimir_mensaje():
    global mensaje, comprimido
    if mensaje == "":
        print("no hay mensaje ingrese primero el mensaje opcion 1")
        return
    comprimido = rle_comprimir_unicode(mensaje)
    print(f"tamano original {len(mensaje.encode('utf-8'))} bytes")
    print(f"tamano comprimido {len(comprimido)} bytes")
    print("mensaje comprimido con rle unicode")


def firmar_hash():
    global hash_fnv1, clave_privada, clave_publica, firma
    if hash_fnv1 is None:
        print("no hay hash calcule primero el hash opcion 2")
        return
    if clave_privada is None or clave_publica is None:
        clave_privada, clave_publica = rsa_generar_claves()
        print("claves rsa generadas")
        mostrar_claves(clave_privada, clave_publica)
    firma = rsa_firmar(hash_fnv1, clave_privada)
    print("firma generada sobre el hash")
    print(f"firma decimal {firma}")


def simular_envio():
    global mensaje, comprimido, firma, clave_publica, paquete_enviado
    if mensaje == "":
        print("no hay mensaje ingrese primero el mensaje opcion 1")
        return
    if comprimido is None:
        print("no hay compresion ejecute opcion 3")
        return
    if firma is None or clave_publica is None:
        print("no hay firma o clave publica ejecute opcion 4")
        return
    paquete_enviado = {
        "comprimido": comprimido,
        "firma": firma,
        "clave_publica": clave_publica
    }
    print("simulacion de envio realizada")
    print("se envia el mensaje comprimido la firma y la clave publica")


def descomprimir_y_verificar():
    global paquete_enviado
    if paquete_enviado is None:
        print("no hay paquete recibido ejecute opcion 5 para simular envio")
        return
    print("simulando recepcion de paquete")
    datos = paquete_enviado["comprimido"]
    firma_rx = paquete_enviado["firma"]
    pub_rx = paquete_enviado["clave_publica"]
    try:
        mensaje_rx = rle_descomprimir_unicode(datos)
    except Exception as e:
        print("fallo al descomprimir mensaje recibido")
        print(f"error {e}")
        return
    print("mensaje recibido descomprimido")
    print(mensaje_rx)
    hash_rx = fnv1a_32(mensaje_rx)
    print("hash recalculado del mensaje recibido")
    mostrar_hash(hash_rx)
    valido = rsa_verificar(hash_rx, firma_rx, pub_rx)
    if valido:
        print("verificacion de firma correcta")
    else:
        print("verificacion de firma incorrecta")
    paquete_enviado["mensaje_rx"] = mensaje_rx
    paquete_enviado["hash_rx"] = hash_rx
    paquete_enviado["firma_valida"] = valido


def mostrar_autenticidad():
    global paquete_enviado
    if paquete_enviado is None or "firma_valida" not in paquete_enviado:
        print("no hay verificacion previa ejecute opcion 6")
        return
    if paquete_enviado["firma_valida"]:
        print("mensaje autentico y no modificado")
    else:
        print("mensaje alterado o firma no valida")

# --------------------------------------- inicio ---------------------------------------
if __name__ == "__main__":
    random.seed()
    print("aplicacion de mensajes seguros con hash fnv1a compresion rle unicode y firma digital rsa")
    menu()
