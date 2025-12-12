import os
import shutil
import hashlib

# Librería cryptography para RSA (PKI y cifrado)
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


# ============================================================
# 0. CONFIGURACIÓN BÁSICA DEL ESCENARIO
# ============================================================

# Nombre de la "ingeniera"
USUARIO = "LilianaIngeniera@polisecure.com"

# Nombres de archivos que vamos a usar
ARCHIVO_CRITICO = "datos_criticos.txt"
ARCHIVO_CORREO = "correo_liliana.txt"

# Carpeta que simula un servidor remoto al que se envía por "SSH"
CARPETA_SERVIDOR = "servidor_remoto"

# Archivos de claves RSA
ARCHIVO_CLAVE_PRIVADA = "liliana_private_key.pem"
ARCHIVO_CLAVE_PUBLICA = "liliana_public_key.pem"


# ============================================================
# 1. CREAR ARCHIVOS DE EJEMPLO (CRÍTICO Y CORREO)
# ============================================================

def crear_archivos_de_ejemplo():
    """
    Archivos de texto simples:
    - datos_criticos.txt: simula un archivo con datos sensibles.
    - correo_liliana.txt: simula el cuerpo de un correo.
    """
    if not os.path.exists(ARCHIVO_CRITICO):
        with open(ARCHIVO_CRITICO, "w", encoding="utf-8") as f:
            f.write("ID Cliente;Nombre;Documento\n")
            f.write("1;Carlos Pérez;123456789\n")
            f.write("2;Ana López;987654321\n")
        print(f"[+] Archivo crítico creado: {ARCHIVO_CRITICO}")
    else:
        print(f"[i] Archivo crítico ya existe: {ARCHIVO_CRITICO}")

    if not os.path.exists(ARCHIVO_CORREO):
        with open(ARCHIVO_CORREO, "w", encoding="utf-8") as f:
            f.write(
                "De: " + USUARIO + "\n"
                "Para: seguridad@polisecure.com\n"
                "Asunto: Resultados poligráficos\n\n"
                "Adjunto los resultados de los servicios realizados esta semana.\n"
                "Por favor revisar la trazabilidad de cada caso.\n"
            )
        print(f"[+] Archivo de correo creado: {ARCHIVO_CORREO}")
    else:
        print(f"[i] Archivo de correo ya existe: {ARCHIVO_CORREO}")


# ============================================================
# 2. HASH SHA-256 / SHA-512 DE UN ARCHIVO Y VERIFICACIÓN
# ============================================================

def calcular_hash_archivo(ruta_archivo: str, algoritmo: str = "sha256") -> str:
    """
    Calcula el hash (SHA-256 o SHA-512) de un archivo.

    :param ruta_archivo: Nombre o ruta del archivo.
    :param algoritmo: "sha256" o "sha512".
    :return: Hash en formato hexadecimal.
    """
    hasher = hashlib.new(algoritmo)

    # Leemos el archivo por partes (chunks) para no cargar todo en memoria
    with open(ruta_archivo, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hasher.update(chunk)

    return hasher.hexdigest()


def demo_hash_integridad():
    """
   Esto Demuestra cómo calcular el hash SHA-256 y SHA-512 de un archivo
    y cómo usarlo para verificar la integridad.
    """
    print("\n=== 2) DEMO HASH SHA-256 / SHA-512 E INTEGRIDAD ===")

    # Calculamos hash original del archivo crítico
    hash256_original = calcular_hash_archivo(ARCHIVO_CRITICO, "sha256")
    hash512_original = calcular_hash_archivo(ARCHIVO_CRITICO, "sha512")

    print(f"SHA-256 original de {ARCHIVO_CRITICO}:\n{hash256_original}\n")
    print(f"SHA-512 original de {ARCHIVO_CRITICO}:\n{hash512_original}\n")

    # Simulamos una verificación posterior: recalculamos el hash y comparamos
    hash256_recalculado = calcular_hash_archivo(ARCHIVO_CRITICO, "sha256")

    if hash256_recalculado == hash256_original:
        print("[OK] Integridad verificada (SHA-256 coincide).")
    else:
        print("[ALERTA] El archivo fue modificado (SHA-256 NO coincide).")


# ============================================================
# 3. GENERACIÓN DE CLAVES RSA (PKI) Y CIFRADO ASIMÉTRICO
# ============================================================

def generar_par_claves_rsa():
    """
    Genera un par de claves RSA (privada y pública) para Liliana
    y las guarda en archivos .pem.
    """
    print("\n=== 3) GENERACIÓN DE CLAVES RSA (PKI) ===")

    # Generamos una clave privada de 2048 bits (tamaño típico)
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    public_key = private_key.public_key()

    # Guardamos la clave privada en un archivo .pem (sin contraseña para el demo)
    with open(ARCHIVO_CLAVE_PRIVADA, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    # Guardamos la clave pública en un archivo .pem
    with open(ARCHIVO_CLAVE_PUBLICA, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    print(f"[+] Clave privada guardada en: {ARCHIVO_CLAVE_PRIVADA}")
    print(f"[+] Clave pública guardada en: {ARCHIVO_CLAVE_PUBLICA}")
    print("[i] En un entorno real, estas claves formarían parte de un PKI con certificados X.509.")


def cargar_clave_publica(ruta_archivo: str):
    """
    Carga una clave pública RSA desde un archivo .pem.
    """
    with open(ruta_archivo, "rb") as f:
        data = f.read()
    public_key = serialization.load_pem_public_key(data)
    return public_key


def cargar_clave_privada(ruta_archivo: str):
    """
    Carga una clave privada RSA desde un archivo .pem (sin contraseña).
    """
    with open(ruta_archivo, "rb") as f:
        data = f.read()
    private_key = serialization.load_pem_private_key(data, password=None)
    return private_key


def cifrar_mensaje_con_clave_publica(mensaje: bytes, public_key) -> bytes:
    """
    Cifra un mensaje con la clave pública usando RSA-OAEP.
    """
    ciphertext = public_key.encrypt(
        mensaje,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext


def descifrar_mensaje_con_clave_privada(ciphertext: bytes, private_key) -> bytes:
    """
    Descifra un mensaje cifrado con la clave pública usando la clave privada.
    """
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext


def tamano_maximo_rsa_oaep(public_key) -> int:
    """
    Calcula el tamaño máximo de datos que se pueden cifrar directamente con RSA+OAEP+SHA256.
    """
    key_size_bytes = public_key.key_size // 8            # 2048 bits -> 256 bytes
    hash_len = hashes.SHA256().digest_size              # 32 bytes
    max_len = key_size_bytes - 2 * hash_len - 2         # fórmula de OAEP
    return max_len


def demo_cifrado_asimetrico_archivo():
    """
    Demuestra un cifrado sencillo de contenido de archivo usando RSA.
    (Solo para archivos pequeños, como un correo o un texto corto)
    """
    print("\n=== 3b) DEMO CIFRADO ASIMÉTRICO DE ARCHIVO ===")

    # se Carga las claves
    public_key = cargar_clave_publica(ARCHIVO_CLAVE_PUBLICA)
    private_key = cargar_clave_privada(ARCHIVO_CLAVE_PRIVADA)

    # Leemos el archivo de correo (texto corto)
    with open(ARCHIVO_CORREO, "rb") as f:
        contenido = f.read()

    print(f"[i] Tamaño del correo en bytes: {len(contenido)}")

    # Se Calcula el tamaño máximo que soporta RSA+OAEP
    max_len = tamano_maximo_rsa_oaep(public_key)
    print(f"[i] Tamaño máximo cifrable con RSA+OAEP: {max_len} bytes")

    # Si el correo es más grande, lo recortamos para la demo
    if len(contenido) > max_len:
        print("[i] El correo es más grande que el límite,")
        print("    para la demostración se cifran solo las primeras líneas.\n")
        contenido_a_cifrar = contenido[:max_len]
    else:
        contenido_a_cifrar = contenido

    # Ciframos el contenido con la clave pública
    cifrado = cifrar_mensaje_con_clave_publica(contenido_a_cifrar, public_key)

    # Guardamos el correo cifrado
    archivo_cifrado = "correo_liliana_cifrado.bin"
    with open(archivo_cifrado, "wb") as f:
        f.write(cifrado)

    print(f"[+] Correo cifrado guardado en: {archivo_cifrado}")

    # Ahora lo desciframos con la clave privada para comprobar
    with open(archivo_cifrado, "rb") as f:
        datos_cifrados = f.read()

    descifrado = descifrar_mensaje_con_clave_privada(datos_cifrados, private_key)

    # Mostramos una parte del contenido descifrado (para verificar)
    print("\n[OK] Contenido descifrado (primeras líneas):")
    print(descifrado.decode("utf-8").splitlines()[0:5])


# ============================================================
# 4. SIMULACIÓN DE ENVÍO SEGURO TIPO SSH
# ============================================================

def demo_envio_tipo_ssh():
    """
    Simula un envío seguro de un archivo usando un comando estilo SSH/SCP.
    No usa red real, solo copia el archivo a una carpeta "servidor_remoto".
    """
    print("\n=== 4) DEMO ENVÍO SEGURO TIPO SSH (SIMULADO) ===")

    # Creamos la carpeta de servidor remoto si no existe
    os.makedirs(CARPETA_SERVIDOR, exist_ok=True)

    # Archivo que vamos a "enviar" (el crítico)
    origen = ARCHIVO_CRITICO
    destino = os.path.join(CARPETA_SERVIDOR, ARCHIVO_CRITICO)

    # Simulamos el comando SSH/SCP (solo a nivel de texto)
    comando_simulado = f"scp {origen} {USUARIO}@servidor.polisecure.local:/datos_confidenciales/"
    print(f"[COMANDO SSH SIMULADO]\n{comando_simulado}\n")

    # Copiamos el archivo localmente como si fuera al servidor remoto
    shutil.copy2(origen, destino)
    print(f"[+] Archivo '{origen}' copiado a carpeta '{CARPETA_SERVIDOR}' (simulando servidor remoto).")


# ============================================================
# 5. CIFRADO DE UN “CORREO” USANDO LA CLAVE PÚBLICA DEL DESTINATARIO
# ============================================================

def demo_cifrado_correo_con_clave_destinatario():
    """
    Demuestra el cifrado de un correo (archivo .txt) utilizando
    la clave pública del destinatario (en este caso la de Liliana).
    """
    print("\n=== 5) DEMO CIFRADO DE CORREO CON CLAVE PÚBLICA DEL DESTINATARIO ===")

    # Cargamos la clave pública del destinatario (Liliana)
    public_key_destinatario = cargar_clave_publica(ARCHIVO_CLAVE_PUBLICA)

    # Calculamos el tamaño máximo que soporta RSA+OAEP
    max_len = tamano_maximo_rsa_oaep(public_key_destinatario)
    print(f"[i] Tamaño máximo cifrable con RSA+OAEP: {max_len} bytes")

    # Leemos el contenido del correo
    with open(ARCHIVO_CORREO, "rb") as f:
        contenido_correo = f.read()

    print(f"[i] Tamaño real del correo: {len(contenido_correo)} bytes")

    # Si el correo es más grande, lo recortamos para la demo
    if len(contenido_correo) > max_len:
        print("[i] El correo excede el límite de RSA.")
        print("    Para la demostración se cifran solo las primeras líneas.\n")
        contenido_a_cifrar = contenido_correo[:max_len]
    else:
        contenido_a_cifrar = contenido_correo

    # Ciframos el texto del correo
    correo_cifrado = cifrar_mensaje_con_clave_publica(contenido_a_cifrar, public_key_destinatario)

    # Guardamos en un archivo binario que simula el "sobre cifrado"
    archivo_correo_cifrado = "correo_para_liliana_cifrado.bin"
    with open(archivo_correo_cifrado, "wb") as f:
        f.write(correo_cifrado)

    print(f"[+] Correo cifrado con la clave pública del destinatario.")
    print(f"[+] Guardado en: {archivo_correo_cifrado}")
    print("[i] Solo Liliana, con su clave privada, puede descifrar el contenido.")


# ============================================================
# 6. FUNCIÓN PRINCIPAL
# ============================================================

def main():
    print("=== LABORATORIO DE SEGURIDAD - POLISECURE ANALYTICS S.A.S. ===")
    print(f"Usuario: {USUARIO}")

    # 1) Crear archivos de ejemplo
    crear_archivos_de_ejemplo()

    # 2) Hash e integridad de archivo crítico
    demo_hash_integridad()

    # 3) Generar par de claves RSA (PKI)
    generar_par_claves_rsa()

    # 3b) Cifrar/descifrar el archivo de correo con RSA
    demo_cifrado_asimetrico_archivo()

    # 4) Simulación de envío tipo SSH
    demo_envio_tipo_ssh()

    # 5) Cifrado de correo con clave pública del destinatario
    demo_cifrado_correo_con_clave_destinatario()

    print("\n=== FIN DEL LABORATORIO ===")


if __name__ == "__main__":
    main()
