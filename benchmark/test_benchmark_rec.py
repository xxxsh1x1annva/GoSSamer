import pytest
import asyncio
from types import SimpleNamespace
import random
from GoSSamer.crypto.polynomial import polynomials_over, EvalPoint
from GoSSamer.crypto.field import GF, GFElement
from pypairing import ZR
import logging
from pytest import mark
from GoSSamer.crypto.robust_reconstruction import robust_reconstruct
from adkg.elliptic_curve import Subgroup
from adkg.exceptions import adkgError
from GoSSamer.crypto.batch_reconstruction import batch_reconstruct

mul_t_param_list = [
    (100, 7),
    (1000, 7),
    (10000, 7),
    (20000, 7),
    (50000, 7),
    (100000, 7)
]

def make_shares(B, poly, n, robust_field):
    shares = []
    for x in range(1, n + 1):
        share = []
        for b in range(B):
            share.append(robust_field(int(poly[b](x))))
        shares.append((x, share))
    return shares

def make_shares_pre(n, modified_shares):
    shares = []
    for x in range(n):
        shares.append((modified_shares[x][0], [modified_shares[x][1][0]]))
    return shares

def make_futures(shares):
    futures = []
    for idx, val in shares:
        fut = asyncio.Future()
        fut.set_result((idx, val))
        futures.append(fut)
    return futures


async def robust_reconstruct_false_shares(modified_shares, robust_field, n, t, B, poly):
    res = asyncio.Future()

    def cb(r):
        p, errors = r.result()
        if p is None:
            logging.error(
                f"Robust reconstruction for share (id:) "
                f"failed with errors: {errors}!"
            )
            res.set_exception(
                adkgError(f"Failed to open share !")
            )
        else:
            res.set_result((p, errors))


    point = EvalPoint(robust_field, n, use_omega_powers=False)
    futures = make_futures(modified_shares)
    reconstruction = asyncio.create_task(
        robust_reconstruct(futures, robust_field, n, t, point, t, B, max_errors=0)
    )
    reconstruction.add_done_callback(cb)
    robust_poly, errors = await res

    assert robust_poly == poly



@mark.parametrize(
    "batch_multiple, t",
    mul_t_param_list,
)
def test_rec(benchmark, batch_multiple, t):
    loop = asyncio.get_event_loop()
    n = 3*t+1
    B = batch_multiple

    robust_field = GF(Subgroup.BLS12_381)

    polynomial = polynomials_over(robust_field)
    
    poly = []
    for b in range(B):
        poly.append(polynomial.random(t))
    shares = make_shares(B, poly, n, robust_field)

    
    def _prog():
        loop.run_until_complete(robust_reconstruct_false_shares(shares, robust_field, n, t, B, poly))

    benchmark(_prog)
