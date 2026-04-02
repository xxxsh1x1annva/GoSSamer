
from pytest import mark
from contextlib import ExitStack
from random import randint
import asyncio

import logging
from pytest import mark
from random import randint
from GoSSamer.crypto.polynomial import polynomials_over
from hbacss.backup.hbacss import Hbacss0
from GoSSamer.util.misc import print_exception_callback
from hbacss.backup.poly_commit_const_hat import PolyCommitConst, gen_pc_const_crs

from pypairing import G1, ZR

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


# Uncomment this when you want logs from this file.
# logger.setLevel(logging.NOTSET)

mul_t_param_list = [
    (6, 1),
    (20, 1),
    (40, 1),
    (100, 1),
    (6, 3),
    (20, 3),
    (40, 3),
    (100, 3)
]

def get_avss_params(ids, t):
    
    # from pypairing import Curve25519ZR as ZR, Curve25519G as G1
    g = G1.rand()
    h = G1.rand()
    n = len(ids)

    private_keys = [ZR.rand() for i in range(n)]
    public_keys = {ids[i]:g ** private_keys[i] for i in range(n)}
    return g, h, public_keys, private_keys



# class Hbacss0_always_accept_implicates(Hbacss0):
#     async def _handle_implication(self, tag, j, j_sk):
#         await super()._handle_implication(tag, j, j_sk)
#         return True


# class Hbacss0_always_send_and_accept_implicates(Hbacss0_always_accept_implicates):
#     def _handle_dealer_msgs(self, tag, dispersal_msg, rbc_msg):
#         super()._handle_dealer_msgs(tag, dispersal_msg, rbc_msg)
#         return False



async def hbacss0_linear_all_correct(benchmark_router, params):
    (t, n, g, h, pks, sks, crs, secrets, secrets_hat, pc, ids) = params
    sends, recvs, _ = benchmark_router(n)
    avss_tasks = [None] * n
    dealer_id = randint(0, n - 1)

    

    hbavss_list = [None] * n

    for i in range(n):
        hbavss = Hbacss0(pks, sks[i], g, h, ids, t, ids[i], G1, ZR, sends[ids[i]], recvs[ids[i]], pc, client_mode=False)
        hbavss_list[i] = hbavss
        if i == dealer_id:
            avss_tasks[i] = asyncio.create_task(hbavss.avss(0, values=(secrets, secrets_hat)))
        else:
            avss_tasks[i] = asyncio.create_task(hbavss.avss(0, dealer_id=dealer_id))
        avss_tasks[i].add_done_callback(print_exception_callback)
    
    outputs = await asyncio.gather(
        *[hbavss_list[i].output_queue.get() for i in range(n)]
    )
    logger.info("task finish 1")



@mark.parametrize(
    "batch_multiple, t",
    mul_t_param_list,
)
def test_hbacss0_pcl_all_correct(benchmark_router, benchmark, batch_multiple, t):
    loop = asyncio.get_event_loop()
    n = 3 * t + 1
    ids = list(range(n))
    g, h, pks, sks = get_avss_params(ids, t)
    batch_size = batch_multiple * (t + 1)

    alpha = ZR.random()
    crs = gen_pc_const_crs(t, alpha=alpha, g=g, h=h)
    pc = PolyCommitConst(crs)

    secrets, secrets_hat = [ZR.random() for b in range(batch_size)], [ZR.random() for b in range(batch_size)]
    params = (t, n, g, h, pks, sks, crs, secrets, secrets_hat, pc, ids)

    def _prog():
        loop.run_until_complete(hbacss0_linear_all_correct(benchmark_router, params))

    benchmark(_prog)
