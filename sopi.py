import streamlit as st
import base64
import io

# --------------------- S-DES IMPLEMENTATION ---------------------
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]
S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]


def permute(bits, table):
    return [bits[i - 1] for i in table]


def left_shift(bit_list, n):
    return bit_list[n:] + bit_list[:n]


def bits_to_num(bits):
    return int("".join(str(b) for b in bits), 2)


def num_to_bits(num, size):
    return [int(b) for b in bin(num)[2:].zfill(size)]


def sbox_lookup(bits, box):
    row = bits[0] * 2 + bits[3]
    col = bits[1] * 2 + bits[2]
    val = box[row][col]
    return num_to_bits(val, 2)


def generate_subkeys(key10):
    k = permute(key10, P10)
    L, R = k[:5], k[5:]

    L1, R1 = left_shift(L, 1), left_shift(R, 1)
    K1 = permute(L1 + R1, P8)

    L2, R2 = left_shift(L1, 2), left_shift(R1, 2)
    K2 = permute(L2 + R2, P8)

    return K1, K2


def fk(bits8, subkey):
    L, R = bits8[:4], bits8[4:]
    ep = permute(R, EP)
    xor = [ep[i] ^ subkey[i] for i in range(8)]

    left4 = xor[:4]
    right4 = xor[4:]
    s0_out = sbox_lookup(left4, S0)
    s1_out = sbox_lookup(right4, S1)
    p4 = permute(s0_out + s1_out, P4)

    L_new = [L[i] ^ p4[i] for i in range(4)]
    return L_new + R


def encrypt_byte(byte, key10):
    K1, K2 = generate_subkeys(key10)

    bits = num_to_bits(byte, 8)
    bits = permute(bits, IP)

    out = fk(bits, K1)
    out = out[4:] + out[:4]
    out = fk(out, K2)

    out = permute(out, IP_INV)
    return bits_to_num(out)


def decrypt_byte(byte, key10):
    K1, K2 = generate_subkeys(key10)

    bits = num_to_bits(byte, 8)
    bits = permute(bits, IP)

    out = fk(bits, K2)
    out = out[4:] + out[:4]
    out = fk(out, K1)

    out = permute(out, IP_INV)
    return bits_to_num(out)


# --------------------- STREAMLIT UI ---------------------
st.title("🔐 S-DES Encryption/Decryption with Streamlit")
st.write("Aplikasi untuk enkripsi & dekripsi teks maupun file menggunakan algoritma S-DES.")

key_input = st.text_input("Masukkan kunci (10 bit, contoh: 0110011010):")

def parse_key(s):
    if len(s) == 10 and all(c in "01" for c in s):
        return [int(b) for b in s]
    return None

key_bits = parse_key(key_input)
if not key_bits:
    st.warning("Masukkan kunci valid (10 bit biner).")

# --------------------- TEXT ENCRYPTION ---------------------
st.header("📝 Enkripsi / Dekripsi Teks")
plain_text = st.text_area("Masukkan plaintext:")

if st.button("Encrypt Text"):
    if not key_bits:
        st.error("Kunci salah atau belum diinput.")
    else:
        byte_arr = plain_text.encode("utf-8")
        encrypted = bytes([encrypt_byte(b, key_bits) for b in byte_arr])
        st.success("Teks berhasil dienkripsi!")
        st.code(encrypted.hex(" "))
        st.text_area("Base64:", base64.b64encode(encrypted).decode(), height=100)

cipher_b64 = st.text_area("Masukkan ciphertext (Base64) untuk dekripsi:")
if st.button("Decrypt Text"):
    if not key_bits:
        st.error("Kunci salah.")
    else:
        try:
            cipher_bytes = base64.b64decode(cipher_b64)
            decrypted = bytes([decrypt_byte(b, key_bits) for b in cipher_bytes])
            st.success("Dekripsi berhasil!")
            st.code(decrypted.decode(errors="replace"))
        except Exception:
            st.error("Ciphertext Base64 salah atau kunci salah.")

# --------------------- FILE ENCRYPTION ---------------------
st.header("📁 Enkripsi / Dekripsi File")
file = st.file_uploader("Upload file untuk dienkripsi/didekripsi", type=None)

col1, col2 = st.columns(2)

with col1:
    if st.button("Encrypt File"):
        if file and key_bits:
            data = file.read()
            out = bytes([encrypt_byte(b, key_bits) for b in data])
            st.success("File terenkripsi!")
            st.download_button("Download Encrypted File", out, file.name + ".sdes")
        else:
            st.error("Upload file dan masukkan kunci valid.")

with col2:
    if st.button("Decrypt File"):
        if file and key_bits:
            data = file.read()
            out = bytes([decrypt_byte(b, key_bits) for b in data])
            st.success("File berhasil didekripsi!")
            original_name = file.name.replace(".sdes", "")
            st.download_button("Download Decrypted File", out, original_name)
        else:
            st.error("Upload file dan masukkan kunci valid.")

st.info("Catatan: Semua byte file diproses dengan S-DES. Header file ikut terenkripsi sehingga file tidak dapat dibuka sampai didekripsi kembali.")
