import random
from math import gcd

def lcm(a, b):
    return abs(a * b) // gcd(a, b)

def mod_inverse(a, m):
    # extended euclidean algorithm
    def egcd(a, b):
        if a == 0:
            return b, 0, 1
        g, x, y = egcd(b % a, a)
        return g, y - (b // a) * x, x
    
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise Exception('no inverse')
    return x % m

def is_prime(n, k=10):
    # miller-rabin test
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits):
    while True:
        p = random.getrandbits(bits)
        p |= (1 << bits - 1) | 1  # make sure its odd and has right bit length
        if is_prime(p):
            return p

def L(x, n):
    # the L function from paillier paper
    return (x - 1) // n


class PaillierKeypair:
    def __init__(self, bits=512):
        # generate two primes
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        
        self.n = p * q
        self.n_sq = self.n * self.n
        self.g = self.n + 1  # simplified generator
        
        # private key stuff
        self.lam = lcm(p - 1, q - 1)
        self.mu = mod_inverse(L(pow(self.g, self.lam, self.n_sq), self.n), self.n)
    
    def get_public_key(self):
        return (self.n, self.g)
    
    def get_private_key(self):
        return (self.lam, self.mu)


def encrypt(m, public_key):
    n, g = public_key
    n_sq = n * n
    
    # pick random r
    while True:
        r = random.randrange(1, n)
        if gcd(r, n) == 1:
            break
    
    # c = g^m * r^n mod n^2
    c = (pow(g, m, n_sq) * pow(r, n, n_sq)) % n_sq
    return c


def decrypt(c, public_key, private_key):
    n, g = public_key
    lam, mu = private_key
    n_sq = n * n
    
    # m = L(c^lam mod n^2) * mu mod n
    x = pow(c, lam, n_sq)
    m = (L(x, n) * mu) % n
    return m


# quick test
if __name__ == "__main__":
    print("generating keys...")
    keys = PaillierKeypair(bits=512)
    pub = keys.get_public_key()
    priv = keys.get_private_key()
    
    msg = 42
    print(f"original: {msg}")
    
    ct = encrypt(msg, pub)
    print(f"encrypted: {ct}")
    
    pt = decrypt(ct, pub, priv)
    print(f"decrypted: {pt}")
    
    # test homomorphic addition
    a, b = 15, 27
    ct_a = encrypt(a, pub)
    ct_b = encrypt(b, pub)
    ct_sum = (ct_a * ct_b) % (pub[0] ** 2)
    result = decrypt(ct_sum, pub, priv)
    print(f"\nhomomorphic test: {a} + {b} = {result}")
