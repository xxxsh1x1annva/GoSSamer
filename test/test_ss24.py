from pytest import mark
from random import randint
import asyncio
from GoSSamer.crypto.polynomial import polynomials_over, get_omega
from GoSSamer.util.misc import print_exception_callback
from GoSSamer.protocol.ss24.ss24 import SS24, BadDealer
from pypairing import ZR
import logging

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)


@mark.asyncio
async def test_acss_share_fault(test_router):
    t = 1
    batch_size = 4
    field = ZR

    n = 3 * t + 1
    receiver_ids = [i+4 for i in range(n)]
    dealer_id = 0
    all_ids = receiver_ids + [dealer_id]

    n = len(receiver_ids)

    sends, recvs, _ = test_router(max(all_ids) + 1)

    values = [field.random() for _ in range(batch_size)]
    logger.debug(f"External dealer ID: {dealer_id}")
    logger.debug(f"Receiver IDs: {receiver_ids}, all ids {all_ids}")
    logger.debug(f"Original secrets: {values}")

    acss_tasks = {}
    acss_list = {}

    for node_id in all_ids:
        if node_id == dealer_id:
            acss = BadDealer(
                n=n,
                t=t,
                batch_size=batch_size,
                my_id=node_id,
                send=sends[node_id],
                recv=recvs[node_id],
                field=field,
                omega=None,
                receiver_ids=receiver_ids
            )
        else:
            acss = SS24(
                n=n,
                t=t,
                batch_size=batch_size,
                my_id=node_id,
                send=sends[node_id],
                recv=recvs[node_id],
                field=field,
                omega=None,
                receiver_ids=receiver_ids
            )
        acss_list[node_id] = acss

        if node_id == dealer_id:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, values=values))
        else:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
            acss_tasks[node_id].add_done_callback(print_exception_callback)

    # Only collect output from the receiver nodes
    outputs = await asyncio.gather(
        *[acss_list[i].output_queue.get() for i in receiver_ids]
    )

    logger.debug(f"All receiver nodes output: {outputs}")

    Poly = polynomials_over(field)
    for i in range(batch_size):
        # 收集第i个秘密的份额
        share_points = [(j + 1, outputs[j][2][i]) for j in range(len(outputs))]

        # 使用拉格朗日插值恢复秘密
        recovered = Poly.interpolate_at(share_points[:t + 1], 0)

        # 验证恢复的秘密与原始秘密一致
        if recovered == values[i]:
            logger.debug(f"The originial secret is {values[i]}, the recovered secret is {recovered}, success")


