from random import randint, shuffle
from GoSSamer.crypto.polynomial import get_omega, fnt_decode_step1, fnt_decode_step2 

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

def test_polynomial_scalar_multiplication(galois_field, polynomial):
    Poly = polynomial
    field = galois_field

    p = Poly([1, 2, 3])
    r = field(5)
    result = r * p

    expected = Poly([r * field(1), r * field(2), r * field(3)])
    assert result == expected

def test_poly_eval_at_k(galois_field, polynomial):
    poly1 = polynomial([0, 1])  # y = x
    for i in range(10):
        assert poly1(i) == i

    poly2 = polynomial([10, 0, 1])  # y = x^2 + 10
    for i in range(10):
        assert poly2(i) == pow(i, 2) + 10

    d = randint(1, 50)
    coeffs = [galois_field.random().value for i in range(d)]
    poly3 = polynomial(coeffs)  # random polynomial of degree d
    x = galois_field.random()
    y = sum([pow(x, i) * a for i, a in enumerate(coeffs)])
    assert y == poly3(x)

def test_poly_interpolate_full_check(galois_field, polynomial):
    t = 2                          
    n = 7                         
    num_tests = 100

    Poly = polynomial

    for trial in range(num_tests):
        f = Poly.random(t)

        points = [(i + 1, f(i + 1)) for i in range(n)]

        interp_poly = Poly.interpolate(points[:t + 1])

        for x, y in points:
            assert interp_poly(x) == y, \
                f"Point ({x}, {y}) not on interpolated poly at trial {trial}"


def test_evaluate_fft(galois_field, polynomial):
    d = 2
    coeffs = [galois_field.random().value for i in range(d)]
    poly = polynomial(coeffs)  # random polynomial of degree d
    n = len(poly.coeffs)
    n = n if n & n - 1 == 0 else 2 ** n.bit_length()
    omega = get_omega(galois_field, n)
    fft_result = poly.evaluate_fft(omega, n)
    assert len(fft_result) == n
    for i, a in zip(range(1, 201, 2), fft_result[1:201:2]):  # verify only 100 points
        assert poly(pow(omega, i)) == a


def test_interpolate_fft(galois_field, polynomial):
    d = randint(210, 300)
    y = [galois_field.random().value for i in range(d)]
    n = len(y)
    n = n if n & n - 1 == 0 else 2 ** n.bit_length()
    ys = y + [galois_field(0)] * (n - len(y))
    omega = get_omega(galois_field, n)
    logger.debug(f'ys = {ys}')
    
    poly = polynomial.interpolate_fft(ys, omega)

    point = poly.evaluate_fft(omega, n)
    logger.debug(f'poly = {poly}')
    logger.debug(f'point = {point}')
    for i, a in zip(range(1, 201, 2), ys[1:201:2]):  # verify only 100 points
        assert poly(pow(omega, i)) == a



# def test_interp_extrap(galois_field, polynomial):
#     d = randint(210, 300)
#     y = [galois_field.random().value for i in range(d)]
#     n = len(y)
#     n = n if n & n - 1 == 0 else 2 ** n.bit_length()
#     ys = y + [galois_field(0)] * (n - len(y))
#     omega = get_omega(galois_field, 2 * n)
#     values = polynomial.interp_extrap(ys, omega)
#     for a, b in zip(ys, values[0:201:2]):  # verify only 100 points
#         assert a == b


def test_interp_extrap_cpp(galois_field, polynomial):
    d = randint(210, 300)
    y = [galois_field.random().value for i in range(d)]
    n = len(y)
    n = n if n & n - 1 == 0 else 2 ** n.bit_length()
    ys = y + [0] * (n - len(y))
    omega = get_omega(galois_field, 2 * n)
    values = polynomial.interp_extrap_cpp(ys, omega)
    for a, b in zip(ys, values[0:201:2]):  # verify only 100 points
        assert a == b


def test_fft_decode_nt(galois_field, polynomial):
    t = 2
    n = 7
    coeffs = [galois_field.random().value for i in range(t + 1)]
    poly = polynomial(coeffs)
    n = n if n & n - 1 == 0 else 2 ** n.bit_length()
    omega2 = get_omega(galois_field, 2 * n)
    omega = omega2 ** 2

    # Create shares and erasures
    zs = list(range(n))
    shuffle(zs)
    zs = zs[:t + 1]
    ys = list(poly.evaluate_fft(omega, n))
    ys = [ys[i] for i in zs]

    as_, ais_ = fnt_decode_step1(polynomial, zs, omega2, n)
    prec_ = fnt_decode_step2(polynomial, zs, ys, as_, ais_, omega2, n)
    print("Prec_(X):", prec_)
    print("P(X):", poly)
    assert prec_.coeffs == poly.coeffs

def test_threshold_fft_decode(galois_field, polynomial):
    # Step 1: 设定 t 和 n
    t = 100
    n = 3 * t + 1  # 即 n = 301，足够大，满足 FFT 要求

    # Step 2: 构造次数 ≤ t 的多项式
    coeffs = [galois_field.random().value for _ in range(t + 1)]
    poly = polynomial(coeffs)

    # Step 3: 向上取整为 2 的幂次 n_fft
    n_fft = n if n & (n - 1) == 0 else 2 ** n.bit_length()

    # Step 4: 获取单位根
    omega2 = get_omega(galois_field, 2 * n_fft)  # 2n 阶单位根
    omega = omega2 ** 2                          # n 阶单位根

    # Step 5: 在 n_fft 个单位根点上求值
    full_ys = list(poly.evaluate_fft(omega, n_fft))  # 共 n_fft 个点
    xs = list(range(n_fft))[:n]                      # 取前 n 个点（也可以随机 n 个）

    # Step 6: 随机选择 t+1 个点进行重建
    shuffle(xs)
    zs = xs[:t + 1]  # t+1 个 x 点索引
    ys = [full_ys[i] for i in zs]  # 对应的 y 值

    # Step 7: 执行 FFT 插值恢复（与 test_fft_decode 相同）
    as_, ais_ = fnt_decode_step1(polynomial, zs, omega2, n_fft)
    prec_ = fnt_decode_step2(polynomial, zs, ys, as_, ais_, omega2, n_fft)

    # Step 8: 验证是否完全还原
    print("Recovered polynomial:", prec_)
    print("Original polynomial: ", poly)
    assert prec_.coeffs == poly.coeffs
    print("✅ Threshold FFT decode passed.")

def test_fft_decode(galois_field, polynomial):
    d = randint(210, 300)
    coeffs = [galois_field.random().value for i in range(d)]
    poly = polynomial(coeffs)
    n = d
    n = n if n & n - 1 == 0 else 2 ** n.bit_length()
    omega2 = get_omega(galois_field, 2 * n)
    omega = omega2 ** 2

    # Create shares and erasures
    zs = list(range(n))
    shuffle(zs)
    zs = zs[:d]
    ys = list(poly.evaluate_fft(omega, n))
    ys = [ys[i] for i in zs]

    as_, ais_ = fnt_decode_step1(polynomial, zs, omega2, n)
    prec_ = fnt_decode_step2(polynomial, zs, ys, as_, ais_, omega2, n)
    print("Prec_(X):", prec_)
    print("P(X):", poly)
    assert prec_.coeffs == poly.coeffs


def test_poly_interpolate_at(galois_field, polynomial):
    # Take x^2 + 10 as the polynomial
    values = [(i, pow(i, 2) + 10) for i in range(3)]
    k = galois_field.random()
    assert polynomial.interpolate_at(values, k) == pow(k, 2) + 10


def test_poly_interpolate_at_random(galois_field, polynomial):
    t = randint(10, 50)
    random_poly = polynomial.random(t)
    values = [(i, random_poly(i)) for i in range(t + 1)]
    k = galois_field.random()
    assert polynomial.interpolate_at(values, k) == random_poly(k)


# ####################################################################################
# # Test cases to cover the scenario when ZR is used.
# ####################################################################################


# def test_rust_poly_eval_at_k(rust_field, rust_polynomial):
#     def mysum(iterable):
#         i = 0
#         for item in iterable:
#             if i == 0:
#                 out = item*1
#             else:
#                 out += item
#             i += 1
#         return out
    
#     poly1 = rust_polynomial([0, 1])  # y = x
#     for i in range(10):
#         assert poly1(i) == i

#     poly2 = rust_polynomial([10, 0, 1])  # y = x^2 + 10
#     for i in range(10):
#         assert poly2(i) == pow(i, 2) + 10

#     d = randint(1, 50)
#     coeffs = [rust_field.random() for i in range(d)]
#     poly3 = rust_polynomial(coeffs)  # random polynomial of degree d
#     x = rust_field.random()
#     y = mysum([pow(x, i) * a for i, a in enumerate(coeffs)])
#     assert y == poly3(x)


# def test_rust_poly_interpolate_at(rust_field, rust_polynomial):
#     # Take x^2 + 10 as the polynomial
#     values = [(i, pow(i, 2) + 10) for i in range(3)]
#     k = rust_field.random()
#     assert rust_polynomial.interpolate_at(values, k) == pow(k, 2) + 10


# def test_rust_poly_interpolate_at_random(rust_field, rust_polynomial):
#     t = randint(10, 50)
#     random_poly = rust_polynomial.random(t)
#     values = [(i, random_poly(i)) for i in range(t + 1)]
#     k = rust_field.random()
#     assert rust_polynomial.interpolate_at(values, k) == random_poly(k)
