
from pytest import mark
from contextlib import ExitStack
from random import randint
import asyncio
from GoSSamer.crypto.polynomial import polynomials_over, get_omega
from GoSSamer.util.misc import print_exception_callback

from GoSSamer.backup.GoSSamer_acss_20250528 import Gossamer_acss

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


# Uncomment this when you want logs from this file.
# logger.setLevel(logging.NOTSET)

mul_t_param_list = [
    (6, 1),
    (20, 1),
    (40, 1),
    (6, 3),
    (20, 3),
    (40, 3),
    (6, 7),
    (20, 7),
    (40, 7)
]


# class Hbacss0_always_accept_implicates(Hbacss0):
#     async def _handle_implication(self, tag, j, j_sk):
#         await super()._handle_implication(tag, j, j_sk)
#         return True


# class Hbacss0_always_send_and_accept_implicates(Hbacss0_always_accept_implicates):
#     def _handle_dealer_msgs(self, tag, dispersal_msg, rbc_msg):
#         super()._handle_dealer_msgs(tag, dispersal_msg, rbc_msg)
#         return False



async def hbacss0_linear_all_correct(benchmark_router, params):
    (t, n, omega, ids, field, values) = params
    sends, recvs, _ = benchmark_router(n)
    avss_tasks = [None] * n
    dealer_id = randint(0, n - 1)

    acss_tasks = {}
    acss_list = {}

    batch_size = len(values)

    for node_id in ids:
        acss = Gossamer_acss(
            n=n,
            t=t,
            #batch_size=batch_size,
            my_id=node_id,
            send=sends[node_id],
            recv=recvs[node_id],
            field=field,
            omega=omega,
            receiver_ids = ids,
            batch_size=batch_size
        )
        acss_list[node_id] = acss

        if node_id == dealer_id:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, values=values))
        else:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
            acss_tasks[node_id].add_done_callback(print_exception_callback)

    # Only collect output from the receiver nodes
    outputs = await asyncio.gather(
        *[acss_list[i].output_queue.get() for i in ids]
    )

    logger.info("task finish 1")


@mark.parametrize(
    "batch_multiple, t",
    mul_t_param_list,
)
def test_GoSSamer_all_correct(benchmark_router, benchmark, batch_multiple, t, galois_field):
    loop = asyncio.get_event_loop()
    n = 3 * t + 1
    ids = list(range(n))
    batch_size = batch_multiple * (t + 1)
    field = galois_field
    omega = get_omega(field, t + 1)
    values = [field.random() for _ in range(batch_size)]

    params = (t, n, omega, ids, field, values)

    def _prog():
        loop.run_until_complete(hbacss0_linear_all_correct(benchmark_router, params))

    benchmark(_prog)
