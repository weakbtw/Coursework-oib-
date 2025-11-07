from pathlib import Path

# Встановлення шляху до даних і ключів
DATA = Path(__file__).parent / "data"
KEYS = Path(__file__).parent / "keys"

# Параметри варіанту
N_MAX = 10  # кількість користувачів
S_ATTEMPTS = 2  # кількість спроб автентифікації
T_PERIOD = 300  # період перевірки (5 хвилин)

# Параметри криптографії
R_DEC_DIGITS = 16  # довжина ключа ElGamal
A_PARAM = 4  # параметр для формули Y = e^(4 * X)
ALG_NAME = "ElGamal"  # алгоритм
