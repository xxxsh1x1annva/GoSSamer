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
    (10000, 10),
    (10000, 16),
    (10000, 22),
    (10000, 28),
]

def make_shares(B, poly, n, robust_field):
    shares = []
    for x in range(1, n + 1):
        share = []
        for b in range(B):
            share.append(robust_field(int(poly[b](x))))
        shares.append((x, share))
    return shares

def make_shares_pre(n, modified_shares, idx):
    shares = []
    for x in range(n):
        shares.append((modified_shares[x][0], [modified_shares[x][1][idx]]))
    return shares

def make_shares_post(n, modified_shares, idxs):
    shares = []
    for x in range(n):
        share = []
        for idx in idxs:
            share.append(modified_shares[x][1][idx])
        shares.append((modified_shares[x][0], share))
    return shares

def make_futures(shares):
    futures = []
    for idx, val in shares:
        fut = asyncio.Future()
        fut.set_result((idx, val))
        futures.append(fut)
    return futures


async def robust_reconstruct_false_shares(modified_shares, robust_field, n, t, B, poly):
    # poly_rec = []
    # errors_total = set()
    # for i in range(B):
    #     res = asyncio.Future()

    #     modified_shares_pre = make_shares_pre(n, modified_shares, i)
    #     futures = make_futures(modified_shares_pre)
    #     point = EvalPoint(robust_field, n, use_omega_powers=False)
    #     reconstruction = asyncio.create_task(
    #         robust_reconstruct(futures, robust_field, n, t, point, t, 1, errors = errors_total)
    #     )

    #     def cb(r):
    #         p, errors = r.result()
    #         if p is None:
    #             logging.error(
    #                 f"Robust reconstruction for share (id:) "
    #                 f"failed with errors: {errors}!"
    #             )
    #             res.set_exception(
    #                 adkgError(f"Failed to open share !")
    #             )
    #         else:
    #             res.set_result((p, errors))

    #     reconstruction.add_done_callback(cb)
    #     robust_poly_pre, errors = await res
    #     poly_rec.extend(robust_poly_pre)

    #     errors_total = set(errors_total) | set(errors)

    #     logging.debug(f"i = {i}, errors: {errors_total}")

    #     if len(errors_total) == t:

    #         res = asyncio.Future()

    #         modified_shares_post = make_shares_post(n, modified_shares, range(len(poly_rec), B))
    #         futures = make_futures(modified_shares_post)
    #         reconstruction = asyncio.create_task(
    #             robust_reconstruct(futures, robust_field, n, t, point, t, B-len(poly_rec), errors = errors_total)
    #         )
    #         reconstruction.add_done_callback(cb)
    #         robust_poly, _ = await res
    #         poly_rec.extend(robust_poly)
    #         assert poly_rec == poly
    #         break
        res = asyncio.Future()
        poly_rec = []
        errors_total = set()

        futures = make_futures(modified_shares)
        point = EvalPoint(robust_field, n, use_omega_powers=False)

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

        reconstruction = asyncio.create_task(
            robust_reconstruct(futures, robust_field, n, t, point, t, B, errors = errors_total)
        )
        reconstruction.add_done_callback(cb)
        robust_poly, _ = await res
        poly_rec.extend(robust_poly)
        assert poly_rec == poly

    



@mark.parametrize(
    "batch_multiple, t",
    mul_t_param_list,
)
def test_robust_rec(benchmark, batch_multiple, t):
    loop = asyncio.get_event_loop()
    n = 3*t+1
    B = batch_multiple

    robust_field = GF(Subgroup.BLS12_381)

    polynomial = polynomials_over(robust_field)
    
    poly = []
    for b in range(B):
        poly.append(polynomial.random(t))
    shares = make_shares(B, poly, n, robust_field)

    num_false_shares = t
    false_share_indices = range(t)

    modified_shares = []
    for i, (idx, val) in enumerate(shares):
        if i in false_share_indices:
            new_val = []
            for b in range(B):
                while True:
                    random_val = robust_field.random()
                    if random_val != val[b]:
                        new_val.append(random_val)
                        break
            modified_shares.append((idx, new_val))
        else:
            modified_shares.append((idx, val))
    
    def _prog():
        loop.run_until_complete(robust_reconstruct_false_shares(modified_shares, robust_field, n, t, B, poly))

    benchmark(_prog)
