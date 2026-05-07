
import re, time, math, string, itertools, logging, os
from enum import Enum
from dataclasses import dataclass
from typing import List, Optional, Tuple, Dict
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from io import BytesIO
import base64

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s',
                    handlers=[logging.FileHandler('password_analyzer.log'), logging.StreamHandler()])
logger = logging.getLogger(__name__)


class StrengthLevel(Enum):
    VERY_WEAK  = 0
    WEAK       = 1
    MEDIUM     = 2
    STRONG     = 3
    VERY_STRONG = 4


@dataclass
class StrengthResult:
    score: int
    level: StrengthLevel
    entropy_bits: float
    feedback: List[str]
    suggestions: List[str]
    time_to_crack_display: str
    crack_time_seconds: float
    has_uppercase: bool
    has_lowercase: bool
    has_digits: bool
    has_special: bool
    length: int
    charset_size: int


@dataclass
class AttackResult:
    attack_type: str
    cracked: bool
    password_found: Optional[str]
    time_taken_ms: float
    attempts: int
    attempts_per_second: float
    message: str


# ──────────────────────────────────────────────
# WORDLIST  (200+ common passwords)
# ──────────────────────────────────────────────
DICTIONARY_WORDLIST = [
    "123456","password","123456789","12345678","12345","111111","1234567",
    "sunshine","qwerty","iloveyou","princess","admin","welcome","666666",
    "abc123","football","123123","monkey","654321","charlie","donald",
    "password1","qwerty123","password123","dragon","master","hello","login",
    "pass","test","changeme","default","secret","baseball","soccer","hockey",
    "letmein","shadow","superman","michael","batman","trustno1","daniel",
    "andrew","jessica","computer","1qaz2wsx","passw0rd","1q2w3e4r","zaq1zaq1",
    "qwertyuiop","asdfghjkl","zxcvbnm","qazwsx","1q2w3e","p@ssword",
    "p@$$word","Pa$$w0rd","Password1","PASSWORD","QWERTY","aaa","bbb",
    "123","999","696969","9999","3333","5555","1111","2222","4444","6666",
    "7777","8888","0000","11111111","55555555","summer","winter","spring",
    "flower","matrix","alone","lovely","pass123","root","toor","alpine",
    "raspberry","hunter2","hunter","swordfish","muffin","cookie","chocolate",
    "sunshine123","flower123","shadow123","superman123","batman123","dragon123",
    "starwars","maverick","jordan23","Password123","passw0rd","Passw0rd",
    "p4ssword","pa$$word","pass@123","pass@1234","admin123","admin@123",
    "root@123","abc@123","welcome1","welcome123","qwerty@123","qwerty1",
    "India@123","india123","hello123","love123","iloveyou123","mypassword",
    "mypass","secret123","secretpass","football1","baseball1","soccer1",
    "hockey1","superman1","batman1","dragon1","master1","shadow1","monkey1",
    "football123","baseball123","soccer123","hockey123","superman123",
    "p@ssw0rd","p@ssword1","p@ssword123","pass1234","pass12345",
    "password!","password@","password#","123password","password321",
    "qwerty12","qwerty1234","qwerty12345","1234qwerty","abc1234","1234abc",
    "abcd1234","1234abcd","admin1234","admin12345","root1234","test1234",
    "test123","guest","guest123","user","user123","user1234","user12345",
    "enter","enter123","pass!","pass!!","pass@!","pass#!","pass$!",
    "!password","@password","#password","$password","%password",
    "compaq","access","access14","austin","1111111","11111","121212",
    "1234","12341234","123456a","654321a","a123456","a12345","a1234567",
    "a123456789","aa123456","123abc","abc123456","abcd","abcdef","abcdefg",
    "qazwsxedc","1q2w3e4r5t","1qazxsw2","superman2","batman2","ninja",
    "warrior","ranger","hunter3","killer","master123","love","love1",
    "love12","love123","iloveu","iloveyou1","iloveyou12","iloveyou123",
]


# ──────────────────────────────────────────────
# STRENGTH CHECKER
# ──────────────────────────────────────────────
class PasswordStrengthChecker:
    SEQUENTIAL = ['abcdefghijklmnopqrstuvwxyz','qwertyuiopasdfghjklzxcvbnm',
                  '0123456789','9876543210','zyxwvutsrqponmlkjihgfedcba']
    LEET = {'@':'a','3':'e','1':'i','0':'o','5':'s','$':'s','!':'i'}

    def check(self, password: str) -> StrengthResult:
        score = 0
        feedback, suggestions = [], []
        length = len(password)

        has_lower   = bool(re.search(r'[a-z]', password))
        has_upper   = bool(re.search(r'[A-Z]', password))
        has_digit   = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))

        cs = 0
        if has_lower:   cs += 26
        if has_upper:   cs += 26
        if has_digit:   cs += 10
        if has_special: cs += 32
        if cs == 0:     cs = 1
        entropy = length * math.log2(cs)

        # Length (0-30 pts)
        if   length >= 16: score += 30
        elif length >= 12: score += 22
        elif length >= 8:  score += 12
        elif length >= 6:  score += 5
        else:
            feedback.append("Password is too short (minimum 8 characters recommended).")
            suggestions.append("Use at least 12 characters for strong security.")

        # Variety (0-40 pts)
        for flag, pts, msg in [
            (has_lower,   10, "Add lowercase letters (a-z)."),
            (has_upper,   10, "Add uppercase letters (A-Z)."),
            (has_digit,   10, "Add numbers (0-9)."),
            (has_special, 10, "Add special characters (!@#$%^&*)."),
        ]:
            if flag: score += pts
            else:    suggestions.append(msg)

        # Entropy bonus (0-20 pts)
        if   entropy >= 80: score += 20
        elif entropy >= 60: score += 15
        elif entropy >= 40: score += 10
        elif entropy >= 28: score += 5

        # Penalties
        penalty = 0
        lower_pwd = password.lower()

        for seq in self.SEQUENTIAL:
            for i in range(len(seq) - 2):
                if seq[i:i+3] in lower_pwd:
                    penalty += 5
                    feedback.append(f"Contains sequential characters '{seq[i:i+3]}'.")
                    break

        if re.search(r'(.)\1{2,}', password):
            penalty += 5
            feedback.append("Contains repeated characters (e.g. 'aaa').")

        common_words = ['password','pass','user','login','admin','qwerty','letmein','abc']
        for w in common_words:
            if w in lower_pwd:
                penalty += 10
                feedback.append(f"Contains common word '{w}'.")
                break

        norm = lower_pwd
        for sub, ch in self.LEET.items():
            norm = norm.replace(sub, ch)
        for w in ['password','admin','letmein']:
            if w in norm and w not in lower_pwd:
                penalty += 5
                feedback.append("Contains a common word with leet-speak substitution.")
                break

        score = max(0, min(100, score - penalty))

        if   score >= 80: level = StrengthLevel.VERY_STRONG
        elif score >= 60: level = StrengthLevel.STRONG
        elif score >= 40: level = StrengthLevel.MEDIUM
        elif score >= 20: level = StrengthLevel.WEAK
        else:             level = StrengthLevel.VERY_WEAK

        if not feedback:
            feedback.append("No critical weaknesses detected.")

        secs, disp = self._crack_time(entropy)
        return StrengthResult(score=score, level=level, entropy_bits=round(entropy, 2),
                              feedback=feedback, suggestions=suggestions,
                              time_to_crack_display=disp, crack_time_seconds=secs,
                              has_uppercase=has_upper, has_lowercase=has_lower,
                              has_digits=has_digit, has_special=has_special,
                              length=length, charset_size=cs)

    def _crack_time(self, bits: float) -> Tuple[float, str]:
        GPS = 1e9  # guesses/sec (GPU)
        s = (2 ** bits) / GPS
        if s < 1:           return s, "< 1 second"
        if s < 60:          return s, f"{s:.1f} seconds"
        if s < 3600:        return s, f"{s/60:.1f} minutes"
        if s < 86400:       return s, f"{s/3600:.1f} hours"
        if s < 31536000:    return s, f"{s/86400:.1f} days"
        if s < 3.154e9:     return s, f"{s/31536000:.1f} years"
        if s < 3.154e12:    return s, f"{s/3.154e9:.1f} thousand years"
        if s < 3.154e15:    return s, f"{s/3.154e12:.1f} million years"
        return s, f"{s/3.154e15:.2e} billion years"


# ──────────────────────────────────────────────
# DICTIONARY ATTACK
# ──────────────────────────────────────────────
class DictionaryAttack:
    def __init__(self, wordlist: Optional[List[str]] = None):
        self.wordlist = wordlist or DICTIONARY_WORDLIST

    def attack(self, password: str) -> AttackResult:
        logger.info(f"Dictionary attack | len={len(password)}")
        attempts = 0
        found, found_word = False, None
        t0 = time.perf_counter()

        for word in self.wordlist:
            for variant in [word, word.capitalize(), word.upper(), word.lower()]:
                attempts += 1
                if variant == password:
                    found, found_word = True, variant
                    break
            if found:
                break

        elapsed_ms = (time.perf_counter() - t0) * 1000
        rate = attempts / max(elapsed_ms / 1000, 1e-9)

        if found:
            msg = f"CRACKED! Found '{found_word}' after {attempts:,} attempts in {elapsed_ms:.3f} ms."
        else:
            msg = f"Not found in dictionary. Checked {attempts:,} variants in {elapsed_ms:.3f} ms."

        logger.info(msg)
        return AttackResult(attack_type="Dictionary Attack", cracked=found,
                            password_found=found_word, time_taken_ms=round(elapsed_ms, 4),
                            attempts=attempts, attempts_per_second=round(rate), message=msg)


# ──────────────────────────────────────────────
# BRUTE-FORCE ATTACK
# ──────────────────────────────────────────────
class BruteForceAttack:
    MAX_REAL_LEN = 6

    def attack(self, password: str) -> AttackResult:
        logger.info(f"Brute-force attack | len={len(password)}")
        has_lower   = bool(re.search(r'[a-z]', password))
        has_upper   = bool(re.search(r'[A-Z]', password))
        has_digit   = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))

        if has_special:
            charset = string.ascii_letters + string.digits + string.punctuation
        elif has_upper and has_lower:
            charset = string.ascii_letters + string.digits
        elif has_lower or has_upper:
            charset = string.ascii_lowercase + string.digits
        else:
            charset = string.digits

        if len(password) <= self.MAX_REAL_LEN:
            return self._real(password, charset)
        return self._extrapolate(password, charset)

    def _real(self, password: str, charset: str) -> AttackResult:
        attempts, found = 0, False
        t0 = time.perf_counter()
        for ln in range(1, len(password) + 1):
            for combo in itertools.product(charset, repeat=ln):
                attempts += 1
                if ''.join(combo) == password:
                    found = True
                    break
            if found:
                break
        elapsed_ms = (time.perf_counter() - t0) * 1000
        rate = attempts / max(elapsed_ms / 1000, 1e-9)
        msg = (f"CRACKED in {elapsed_ms:.2f} ms after {attempts:,} attempts ({rate:,.0f} g/s)."
               if found else f"Completed {attempts:,} attempts without cracking.")
        return AttackResult(attack_type="Brute-Force (Real)", cracked=found,
                            password_found=password if found else None,
                            time_taken_ms=round(elapsed_ms, 4), attempts=attempts,
                            attempts_per_second=round(rate), message=msg)

    def _extrapolate(self, password: str, charset: str) -> AttackResult:
        t0 = time.perf_counter()
        attempts = 0
        sample = password[:4]
        for combo in itertools.product(charset, repeat=4):
            attempts += 1
            if ''.join(combo) == sample or (time.perf_counter() - t0) > 2.0:
                break
        elapsed = time.perf_counter() - t0
        rate = attempts / max(elapsed, 1e-9)

        ln = len(password)
        total = sum(len(charset) ** l for l in range(1, ln + 1))
        est_s = total / rate

        if   est_s < 60:        ts = f"{est_s:.1f} seconds"
        elif est_s < 3600:      ts = f"{est_s/60:.1f} minutes"
        elif est_s < 86400:     ts = f"{est_s/3600:.1f} hours"
        elif est_s < 31536000:  ts = f"{est_s/86400:.1f} days"
        elif est_s < 3.154e9:   ts = f"{est_s/31536000:.1f} years"
        else:                   ts = f"{est_s/3.154e9:.2e} billion years"

        msg = (f"Too long for real-time BF (len={ln}, charset={len(charset)}). "
               f"Benchmark: {rate:,.0f} g/s. Estimated crack time: ~{ts}.")
        return AttackResult(attack_type="Brute-Force (Extrapolated)", cracked=False,
                            password_found=None, time_taken_ms=round(elapsed * 1000, 2),
                            attempts=attempts, attempts_per_second=round(rate), message=msg)


# ──────────────────────────────────────────────
# GRAPH GENERATOR
# ──────────────────────────────────────────────
def generate_length_vs_time_graph() -> str:
    lengths = list(range(4, 21))
    charsets = {
        'Digits only (10)': 10,
        'Lowercase (26)': 26,
        'Alphanumeric (36)': 36,
        'Mixed case + digits (62)': 62,
        'Full ASCII (95)': 95,
    }
    colors = ['#ff6b6b', '#ffa500', '#ffd700', '#7cfc00', '#00bfff']
    GPS = 1e9

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 7))
    fig.patch.set_facecolor('#0a0a14')
    for ax in [ax1, ax2]:
        ax.set_facecolor('#0a0a14')
        for sp in ax.spines.values():
            sp.set_color('#1e1e3c')
        ax.tick_params(colors='#8888aa', labelsize=9)

    for (name, r), color in zip(charsets.items(), colors):
        times = [(r ** l) / GPS for l in lengths]
        ax1.plot(lengths, times, marker='o', ms=5, label=name, color=color, lw=2.2)
    ax1.set_yscale('log')
    ax1.set_xlabel('Password Length', color='#aaaacc', fontsize=11)
    ax1.set_ylabel('Time to Crack (seconds, log scale)', color='#aaaacc', fontsize=11)
    ax1.set_title('Password Length vs Cracking Time\n@ 1 Billion Guesses/sec (GPU)',
                  color='#ddddff', fontsize=13, fontweight='bold', pad=14)
    ax1.legend(fontsize=8, facecolor='#12122a', labelcolor='#ccccee', edgecolor='#2a2a4a')
    ax1.grid(True, alpha=0.15, color='#3a3a5a', ls='--')
    ax1.set_xticks(lengths)

    refs = [('1 Minute', 60, '#ff9999'), ('1 Hour', 3600, '#ffbb66'),
            ('1 Year', 31536000, '#88ff88'), ('1 Century', 3.154e9, '#66ccff')]
    for label, t, rc in refs:
        ax1.axhline(y=t, color=rc, ls=':', alpha=0.45, lw=1)
        ax1.text(4.1, t * 2, label, color=rc, fontsize=7.5, alpha=0.85)

    examples = [
        ('1234',          10, 4),
        ('password',      26, 8),
        ('Password1',     62, 9),
        ('P@ssw0rd!',     95, 9),
        ('Xy#8kL!2mQ',    95, 10),
        ('G7#xK2!pL9@qW', 95, 13),
        ('aB3$eF6&hI9@',  95, 12),
    ]
    ex_names   = [e[0] for e in examples]
    entropies  = [e[2] * math.log2(e[1]) for e in examples]
    bar_colors = ['#ff4444' if e < 28 else '#ff8800' if e < 36 else
                  '#ffcc00' if e < 60 else '#44ff44' if e < 80 else '#00ccff'
                  for e in entropies]

    bars = ax2.barh(ex_names, entropies, color=bar_colors, edgecolor='#1e1e3c', lw=0.8)
    for bar, val in zip(bars, entropies):
        ax2.text(bar.get_width() + 0.8, bar.get_y() + bar.get_height() / 2,
                 f'{val:.1f} bits', va='center', color='#ccccee', fontsize=9)
    for x, col, lbl in [(28, '#ff4444', 'Weak'), (60, '#44ff44', 'Strong'), (80, '#00ccff', 'Very Strong')]:
        ax2.axvline(x=x, color=col, ls='--', alpha=0.6, lw=1)
        ax2.text(x + 0.5, -0.6, lbl, color=col, fontsize=7.5)

    ax2.set_xlabel('Entropy (bits)', color='#aaaacc', fontsize=11)
    ax2.set_title('Password Entropy Comparison\n(Higher = Harder to Crack)',
                  color='#ddddff', fontsize=13, fontweight='bold', pad=14)
    ax2.grid(True, alpha=0.15, color='#3a3a5a', axis='x', ls='--')
    ax2.set_xlim(0, max(entropies) + 18)

    plt.tight_layout(pad=2.5)
    buf = BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight', facecolor='#0a0a14')
    plt.close()
    buf.seek(0)
    img_b64 = base64.b64encode(buf.read()).decode()

    os.makedirs('results', exist_ok=True)
    buf2 = BytesIO()
    fig2 = plt.figure()  # dummy closed above; re-read from b64
    with open('results/length_vs_time.png', 'wb') as f:
        f.write(base64.b64decode(img_b64))

    return img_b64


# ──────────────────────────────────────────────
# MAIN ORCHESTRATOR
# ──────────────────────────────────────────────
class PasswordAnalyzer:
    def __init__(self):
        self.checker  = PasswordStrengthChecker()
        self.dict_atk = DictionaryAttack()
        self.bf_atk   = BruteForceAttack()

    def analyze(self, password: str) -> Dict:
        if not password:
            raise ValueError("Password cannot be empty.")
        sr  = self.checker.check(password)
        da  = self.dict_atk.attack(password)
        bfa = self.bf_atk.attack(password)
        return {
            'password_length':  sr.length,
            'score':            sr.score,
            'level':            sr.level.name,
            'entropy_bits':     sr.entropy_bits,
            'charset_size':     sr.charset_size,
            'time_to_crack':    sr.time_to_crack_display,
            'crack_time_seconds': sr.crack_time_seconds,
            'feedback':         sr.feedback,
            'suggestions':      sr.suggestions,
            'composition': {
                'uppercase': sr.has_uppercase,
                'lowercase': sr.has_lowercase,
                'digits':    sr.has_digits,
                'special':   sr.has_special,
            },
            'dictionary_attack': {
                'cracked':        da.cracked,
                'password_found': da.password_found,
                'time_ms':        da.time_taken_ms,
                'attempts':       da.attempts,
                'rate':           da.attempts_per_second,
                'message':        da.message,
            },
            'brute_force': {
                'cracked':        bfa.cracked,
                'password_found': bfa.password_found,
                'time_ms':        bfa.time_taken_ms,
                'attempts':       bfa.attempts,
                'rate':           bfa.attempts_per_second,
                'message':        bfa.message,
                'attack_type':    bfa.attack_type,
            },
        }


# ──────────────────────────────────────────────
# CLI DEMO
# ──────────────────────────────────────────────
if __name__ == '__main__':
    analyzer = PasswordAnalyzer()
    test_passwords = ['123456', 'P@ssword1', 'Xy#8kL!2mQrZ']
    for pwd in test_passwords:
        print(f"\n{'='*60}")
        r = analyzer.analyze(pwd)
        print(f"Password : {'*' * len(pwd)}")
        print(f"Score    : {r['score']}/100  |  Level: {r['level']}")
        print(f"Entropy  : {r['entropy_bits']} bits")
        print(f"Crack Est: {r['time_to_crack']}")
        print(f"Dict Atk : {r['dictionary_attack']['message']}")
        print(f"BF Atk   : {r['brute_force']['message']}")
    print("\nGenerating graph...")
    generate_length_vs_time_graph()
    print("Graph saved to results/length_vs_time.png")
