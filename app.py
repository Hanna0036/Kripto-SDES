import streamlit as st
import random
import io

class SDES:
    """Implementasi Simplified DES (S-DES)"""
    
    # Tabel permutasi dan S-Box
    P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
    P8 = [6, 3, 7, 4, 8, 5, 10, 9]
    P4 = [2, 4, 3, 1]
    IP = [2, 6, 3, 1, 4, 8, 5, 7]
    IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
    EP = [4, 1, 2, 3, 2, 3, 4, 1]
    
    S0 = [
        [1, 0, 3, 2],
        [3, 2, 1, 0],
        [0, 2, 1, 3],
        [3, 1, 3, 2]
    ]
    
    S1 = [
        [0, 1, 2, 3],
        [2, 0, 1, 3],
        [3, 0, 1, 0],
        [2, 1, 0, 3]
    ]
    
    def __init__(self, key):
        """Inisialisasi dengan kunci 10-bit"""
        if len(key) != 10 or not all(c in '01' for c in key):
            raise ValueError("Kunci harus 10 bit (0 dan 1)")
        self.key = key
        self.k1, self.k2 = self.generate_keys()
        self.steps = []  # Untuk menyimpan langkah-langkah
    
    def permute(self, bits, table):
        """Melakukan permutasi berdasarkan tabel"""
        return ''.join(bits[i-1] for i in table)
    
    def left_shift(self, bits, n):
        """Geser kiri n posisi"""
        return bits[n:] + bits[:n]
    
    def generate_keys(self):
        """Generate K1 dan K2 dari kunci master"""
        # P10
        key_p10 = self.permute(self.key, self.P10)
        
        # Split dan shift untuk K1
        left = key_p10[:5]
        right = key_p10[5:]
        left = self.left_shift(left, 1)
        right = self.left_shift(right, 1)
        k1 = self.permute(left + right, self.P8)
        
        # Shift lagi untuk K2
        left = self.left_shift(left, 2)
        right = self.left_shift(right, 2)
        k2 = self.permute(left + right, self.P8)
        
        return k1, k2
    
    def xor(self, bits1, bits2):
        """XOR dua string bit"""
        return ''.join('0' if b1 == b2 else '1' for b1, b2 in zip(bits1, bits2))
    
    def sbox(self, bits, sbox):
        """Lookup S-Box"""
        row = int(bits[0] + bits[3], 2)
        col = int(bits[1] + bits[2], 2)
        val = sbox[row][col]
        return format(val, '02b')
    
    def f_function(self, right, subkey):
        """Fungsi f dalam S-DES"""
        # Expansion/Permutation
        expanded = self.permute(right, self.EP)
        
        # XOR dengan subkey
        xored = self.xor(expanded, subkey)
        
        # S-Box substitution
        left_half = xored[:4]
        right_half = xored[4:]
        s0_out = self.sbox(left_half, self.S0)
        s1_out = self.sbox(right_half, self.S1)
        
        # P4
        combined = s0_out + s1_out
        return self.permute(combined, self.P4)
    
    def fk(self, bits, subkey):
        """Fungsi Fk"""
        left = bits[:4]
        right = bits[4:]
        
        f_result = self.f_function(right, subkey)
        new_left = self.xor(left, f_result)
        
        return new_left + right
    
    def switch(self, bits):
        """Switch left dan right"""
        return bits[4:] + bits[:4]
    
    def encrypt_block(self, plaintext, visualize=False):
        """Enkripsi 8-bit block"""
        if visualize:
            self.steps = []
            self.steps.append(("Input Plaintext", plaintext))
        
        # Initial Permutation
        ip_result = self.permute(plaintext, self.IP)
        if visualize:
            self.steps.append(("Initial Permutation (IP)", ip_result))
        
        # Fk dengan K1
        fk1_result = self.fk(ip_result, self.k1)
        if visualize:
            self.steps.append((f"Fk dengan K1 ({self.k1})", fk1_result))
        
        # Switch
        switched = self.switch(fk1_result)
        if visualize:
            self.steps.append(("Switch (SW)", switched))
        
        # Fk dengan K2
        fk2_result = self.fk(switched, self.k2)
        if visualize:
            self.steps.append((f"Fk dengan K2 ({self.k2})", fk2_result))
        
        # Inverse Initial Permutation
        ciphertext = self.permute(fk2_result, self.IP_INV)
        if visualize:
            self.steps.append(("Inverse IP (IP⁻¹)", ciphertext))
        
        return ciphertext
    
    def decrypt_block(self, ciphertext):
        """Dekripsi 8-bit block (gunakan K2 dulu, lalu K1)"""
        # Initial Permutation
        ip_result = self.permute(ciphertext, self.IP)
        
        # Fk dengan K2
        fk1_result = self.fk(ip_result, self.k2)
        
        # Switch
        switched = self.switch(fk1_result)
        
        # Fk dengan K1
        fk2_result = self.fk(switched, self.k1)
        
        # Inverse Initial Permutation
        plaintext = self.permute(fk2_result, self.IP_INV)
        
        return plaintext
    
    def encrypt_bytes(self, data):
        """Enkripsi byte data"""
        result = bytearray()
        for byte in data:
            bits = format(byte, '08b')
            encrypted_bits = self.encrypt_block(bits)
            result.append(int(encrypted_bits, 2))
        return bytes(result)
    
    def decrypt_bytes(self, data):
        """Dekripsi byte data"""
        result = bytearray()
        for byte in data:
            bits = format(byte, '08b')
            decrypted_bits = self.decrypt_block(bits)
            result.append(int(decrypted_bits, 2))
        return bytes(result)


def generate_random_key():
    """Generate kunci 10-bit secara random"""
    return ''.join(random.choice('01') for _ in range(10))


def analyze_key_strength(key):
    """Analisis kekuatan kunci"""
    strength_score = 0
    issues = []
    
    # 1. Cek apakah semua 0 atau semua 1
    if key == '0000000000':
        issues.append("⚠️ Kunci lemah: Semua bit bernilai 0")
        return 0, issues
    if key == '1111111111':
        issues.append("⚠️ Kunci lemah: Semua bit bernilai 1")
        return 0, issues
    
    # 2. Cek keseimbangan 0 dan 1
    ones = key.count('1')
    zeros = key.count('0')
    balance_ratio = min(ones, zeros) / max(ones, zeros)
    
    if balance_ratio >= 0.6:
        strength_score += 30
    elif balance_ratio >= 0.4:
        strength_score += 20
        issues.append("⚠️ Keseimbangan bit kurang ideal")
    else:
        strength_score += 10
        issues.append("⚠️ Keseimbangan bit tidak seimbang")
    
    # 3. Cek pola berulang
    has_pattern = False
    for i in range(2, 6):
        pattern = key[:i]
        if key == pattern * (10 // i) + pattern[:10 % i]:
            has_pattern = True
            issues.append(f"⚠️ Terdeteksi pola berulang: '{pattern}'")
            break
    
    if not has_pattern:
        strength_score += 30
    else:
        strength_score += 5
    
    # 4. Cek consecutive bits
    max_consecutive = 1
    current_consecutive = 1
    for i in range(1, 10):
        if key[i] == key[i-1]:
            current_consecutive += 1
            max_consecutive = max(max_consecutive, current_consecutive)
        else:
            current_consecutive = 1
    
    if max_consecutive <= 3:
        strength_score += 25
    elif max_consecutive <= 5:
        strength_score += 15
        issues.append(f"⚠️ Terlalu banyak bit berurutan: {max_consecutive} bit")
    else:
        strength_score += 5
        issues.append(f"⚠️ Sangat banyak bit berurutan: {max_consecutive} bit")
    
    # 5. Bonus untuk entropi tinggi
    unique_pairs = len(set(key[i:i+2] for i in range(9)))
    if unique_pairs >= 3:
        strength_score += 15
    
    if not issues:
        issues.append("✅ Tidak ada masalah terdeteksi")
    
    return min(strength_score, 100), issues


def get_strength_color(score):
    """Dapatkan warna berdasarkan skor"""
    if score >= 80:
        return "🟢", "Kuat", "#4CAF50"
    elif score >= 50:
        return "🟡", "Sedang", "#FFC107"
    else:
        return "🔴", "Lemah", "#F44336"


def main():
    st.set_page_config(page_title="S-DES Encryption Enhanced", page_icon="🔐", layout="wide")
    
    st.title("🔐 S-DES Encryption/Decryption Program")
    st.markdown("### *dengan Key Generator, Strength Analyzer & Step Visualizer*")
    st.markdown("---")
    
    # Sidebar untuk kunci
    with st.sidebar:
        st.header("⚙️ Konfigurasi Kunci")
        
        # Key Generator
        col1, col2 = st.columns([3, 1])
        with col1:
            if 'key_input' not in st.session_state:
                st.session_state.key_input = "1010000010"
            
            key_input = st.text_input(
                "Kunci (10 bit)",
                value=st.session_state.key_input,
                max_chars=10,
                help="Kunci harus berupa 10 digit biner (0 atau 1)"
            )
            st.session_state.key_input = key_input
            
            # Indikator jumlah karakter
            char_count = len(key_input)
            if char_count < 10:
                st.caption(f"🔴 {char_count}/10 bit - Masih kurang {10 - char_count} bit")
            elif char_count == 10:
                if all(c in '01' for c in key_input):
                    st.caption(f"🟢 {char_count}/10 bit - Kunci lengkap!")
                else:
                    st.caption(f"🟡 {char_count}/10 bit - Hanya gunakan 0 dan 1")
            else:
                st.caption(f"🔴 {char_count}/10 bit - Terlalu panjang!")
        
        with col2:
            st.write("")
            st.write("")
            if st.button("🎲", help="Generate Random Key"):
                st.session_state.key_input = generate_random_key()
                st.rerun()
        
        # Key Strength Indicator
        if len(key_input) == 10 and all(c in '01' for c in key_input):
            st.markdown("---")
            st.subheader("🛡️ Analisis Kekuatan Kunci")
            
            score, issues = analyze_key_strength(key_input)
            emoji, label, color = get_strength_color(score)
            
            # Progress bar dengan warna
            st.markdown(f"**Skor Kekuatan: {emoji} {label} ({score}/100)**")
            st.progress(score / 100)
            
            # Detail analisis
            with st.expander("📊 Detail Analisis"):
                for issue in issues:
                    st.write(issue)
                
                ones = key_input.count('1')
                zeros = key_input.count('0')
                st.write(f"- Jumlah bit 1: {ones}")
                st.write(f"- Jumlah bit 0: {zeros}")
        
        st.markdown("---")
        st.markdown("### 📖 Tentang S-DES")
        st.info("""
        **Simplified DES (S-DES)** adalah versi sederhana dari DES untuk pembelajaran.
        
        - Kunci: 10 bit
        - Block size: 8 bit
        - 2 putaran enkripsi
        """)
    
    # Validasi kunci
    if len(key_input) != 10 or not all(c in '01' for c in key_input):
        st.error("⚠️ Kunci tidak valid! Harus 10 bit (0 dan 1)")
        return
    
    try:
        sdes = SDES(key_input)
        score, _ = analyze_key_strength(key_input)
        emoji, label, color = get_strength_color(score)
        st.success(f"✅ Kunci valid: `{key_input}` | Kekuatan: {emoji} {label}")
    except Exception as e:
        st.error(f"❌ Error inisialisasi: {str(e)}")
        return
    
    # Tab untuk berbagai mode
    tab1, tab2, tab3, tab4 = st.tabs([
        "📝 Enkripsi/Dekripsi Teks", 
        "🔍 Visualisasi Step-by-Step",
        "📁 Enkripsi File", 
        "🔓 Dekripsi File"
    ])
    
    with tab1:
        st.header("Enkripsi/Dekripsi Teks")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Enkripsi")
            plaintext = st.text_area("Masukkan Plaintext", height=150)
            
            if st.button("🔒 Enkripsi Teks", use_container_width=True):
                if plaintext:
                    encrypted = sdes.encrypt_bytes(plaintext.encode('utf-8'))
                    encrypted_hex = encrypted.hex()
                    
                    st.success("Berhasil dienkripsi!")
                    st.text_area("Ciphertext (Hex)", encrypted_hex, height=150)
                    
                    # Download button
                    st.download_button(
                        label="💾 Download Ciphertext",
                        data=encrypted,
                        file_name="ciphertext.bin",
                        mime="application/octet-stream"
                    )
                else:
                    st.warning("Masukkan teks terlebih dahulu!")
        
        with col2:
            st.subheader("Dekripsi")
            ciphertext_hex = st.text_area("Masukkan Ciphertext (Hex)", height=150)
            
            if st.button("🔓 Dekripsi Teks", use_container_width=True):
                if ciphertext_hex:
                    try:
                        ciphertext = bytes.fromhex(ciphertext_hex.strip())
                        decrypted = sdes.decrypt_bytes(ciphertext)
                        decrypted_text = decrypted.decode('utf-8')
                        
                        st.success("Berhasil didekripsi!")
                        st.text_area("Plaintext", decrypted_text, height=150)
                    except Exception as e:
                        st.error(f"Error dekripsi: {str(e)}")
                else:
                    st.warning("Masukkan ciphertext terlebih dahulu!")
    
    with tab2:
        st.header("🔍 Visualisasi Step-by-Step Enkripsi")
        st.markdown("Lihat setiap tahap proses enkripsi S-DES secara detail dengan visualisasi interaktif")
        
        col1, col2 = st.columns([2, 1])
        
        with col1:
            demo_input = st.text_input(
                "Masukkan 8-bit binary atau 1 karakter",
                value="01101101",
                help="Masukkan 8 bit binary (contoh: 01101101) atau 1 karakter (contoh: A)"
            )
        
        with col2:
            st.write("")
            st.write("")
            use_ascii = st.checkbox("Input sebagai karakter", value=False)
        
        if st.button("▶️ Jalankan Visualisasi", use_container_width=True):
            try:
                # Convert input
                if use_ascii:
                    if len(demo_input) != 1:
                        st.error("Masukkan tepat 1 karakter!")
                        return
                    binary_input = format(ord(demo_input), '08b')
                    st.info(f"Karakter '{demo_input}' = ASCII {ord(demo_input)} = Binary {binary_input}")
                else:
                    if len(demo_input) != 8 or not all(c in '01' for c in demo_input):
                        st.error("Masukkan tepat 8 bit binary (0 dan 1)!")
                        return
                    binary_input = demo_input
                
                # Encrypt dengan visualisasi
                ciphertext = sdes.encrypt_block(binary_input, visualize=True)
                
                # Tampilkan langkah-langkah dengan visualisasi cantik
                st.markdown("---")
                
                # Info Kunci di bagian atas
                st.markdown("### 🔑 Informasi Kunci")
                
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.info("**MASTER KEY**")
                    st.code(key_input, language=None)
                with col2:
                    st.info("**SUBKEY K1**")
                    st.code(sdes.k1, language=None)
                with col3:
                    st.info("**SUBKEY K2**")
                    st.code(sdes.k2, language=None)
                
                st.markdown("---")
                st.markdown("### 📋 Tahapan Enkripsi")
                
                # Definisi warna dan icon untuk setiap step
                step_colors = ["success", "info", "warning", "error", "info", "success"]
                step_icons = ["📥", "🔄", "🔐", "🔀", "🔐", "🔄"]
                
                # Tampilkan setiap step
                for i, (step_name, step_value) in enumerate(sdes.steps):
                    icon = step_icons[i % len(step_icons)]
                    
                    # Container untuk setiap step
                    with st.container():
                        st.markdown(f"#### {icon} **Step {i+1}: {step_name}**")
                        
                        # Format bit value dengan split L dan R
                        if len(step_value) == 8:
                            col1, col2 = st.columns(2)
                            with col1:
                                st.metric("LEFT (L)", step_value[:4])
                            with col2:
                                st.metric("RIGHT (R)", step_value[4:])
                        else:
                            st.code(step_value, language=None)
                        
                        # Spacing
                        if i < len(sdes.steps) - 1:
                            st.markdown("⬇️")
                            st.markdown("")
                
                # Result box
                st.markdown("---")
                st.success("### ✨ HASIL ENKRIPSI")
                
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Ciphertext (Binary)", ciphertext)
                with col2:
                    st.metric("Decimal", int(ciphertext, 2))
                with col3:
                    st.metric("Hexadecimal", hex(int(ciphertext, 2))[2:].upper().zfill(2))
                
            except Exception as e:
                st.error(f"Error: {str(e)}")
    
    with tab3:
        st.header("Enkripsi File")
        
        uploaded_file = st.file_uploader("Pilih file untuk dienkripsi", type=None)
        
        if uploaded_file is not None:
            file_details = {
                "Nama File": uploaded_file.name,
                "Ukuran": f"{uploaded_file.size:,} bytes",
                "Tipe": uploaded_file.type
            }
            
            col1, col2 = st.columns(2)
            with col1:
                st.json(file_details)
            
            if st.button("🔒 Enkripsi File", use_container_width=True):
                with st.spinner("Mengenkripsi file..."):
                    file_data = uploaded_file.read()
                    encrypted_data = sdes.encrypt_bytes(file_data)
                    
                    st.success(f"✅ File berhasil dienkripsi! ({len(encrypted_data):,} bytes)")
                    
                    # Download button
                    st.download_button(
                        label="💾 Download File Terenkripsi",
                        data=encrypted_data,
                        file_name=f"{uploaded_file.name}.encrypted",
                        mime="application/octet-stream",
                        use_container_width=True
                    )
                    
                    st.info("ℹ️ Simpan kunci Anda dengan aman untuk dekripsi nanti!")
    
    with tab4:
        st.header("Dekripsi File")
        
        encrypted_file = st.file_uploader("Pilih file terenkripsi untuk didekripsi", type=None, key="decrypt")
        
        if encrypted_file is not None:
            file_details = {
                "Nama File": encrypted_file.name,
                "Ukuran": f"{encrypted_file.size:,} bytes"
            }
            
            col1, col2 = st.columns(2)
            with col1:
                st.json(file_details)
            
            if st.button("🔓 Dekripsi File", use_container_width=True):
                with st.spinner("Mendekripsi file..."):
                    try:
                        encrypted_data = encrypted_file.read()
                        decrypted_data = sdes.decrypt_bytes(encrypted_data)
                        
                        st.success(f"✅ File berhasil didekripsi! ({len(decrypted_data):,} bytes)")
                        
                        # Tentukan nama file output
                        original_name = encrypted_file.name
                        if original_name.endswith('.encrypted'):
                            output_name = original_name[:-10]  # Hapus '.encrypted'
                        else:
                            output_name = f"{original_name}.decrypted"
                        
                        # Download button
                        st.download_button(
                            label="💾 Download File Terdekripsi",
                            data=decrypted_data,
                            file_name=output_name,
                            mime="application/octet-stream",
                            use_container_width=True
                        )
                        
                        st.success("✅ File sudah bisa digunakan kembali!")
                    except Exception as e:
                        st.error(f"❌ Error dekripsi: {str(e)}")
    
    # Footer
    st.markdown("---")
    st.markdown(
        """
        <div style='text-align: center'>
            <p>Dibuat dengan Streamlit | S-DES Enhanced Implementation</p>
        </div>
        """,
        unsafe_allow_html=True
    )


if __name__ == "__main__":
    main()