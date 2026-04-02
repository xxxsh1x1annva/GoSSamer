import asyncio

from pytest import mark
import GoSSamer.protocol.Havenpp.poly_commit_log as pc_bullet
import GoSSamer.protocol.Havenpp.haven_batch_proof as pc_havenpp
from GoSSamer.protocol.Havenpp.haven_batch_proof import PolynomialCommitment

from contextlib import ExitStack
from GoSSamer.protocol.Havenpp.havenpp import our_avss
from GoSSamer.protocol.Havenpp.haven_polynomial import get_omega
from GoSSamer.util.misc import print_exception_callback
from GoSSamer.protocol.Havenpp.betterpairing import G1, ZR 


#Uncomment to run havenpp with AMT
#@mark.parametrize(
#     "batch_multiple, t",
#     mul_t_param_list,
# )
#def test_havenpp_AMT(benchmark_router, benchmark, batch_multiple, t):
#    havenpp(PolynomialCommitment.AMT, benchmark_router, benchmark, batch_multiple, t)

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



@mark.parametrize(
     "batch_multiple, t",
     mul_t_param_list,
 )
def test_havenpp_BULLET_PROOFS(benchmark_router, benchmark, batch_multiple, t):
    havenpp(PolynomialCommitment.BULLET_PROOFS, benchmark_router, benchmark, batch_multiple, t)


def get_pc(polycom_type, t):
    n = 3 * t + 1

    pc = None
    omega = None
    com = None
    omegas = pc_havenpp.get_all_roots_of_unity(n)

    if(polycom_type == PolynomialCommitment.BULLET_PROOFS):
        crs = pc_bullet.gen_crs(n)
        pc = pc_bullet.PolyCommitLog(crs=crs, omegas=omegas, degree_max=t)
        com = PolynomialCommitment.BULLET_PROOFS

    return pc_havenpp.HavenPolyCommit(pc, com)


def havenpp(polycom_type, benchmark_router, benchmark, batch_multiple, t):    
    loop = asyncio.get_event_loop()
    n = 3 * t + 1
    p = (n - (t+1))
    num_secrets = batch_multiple * (t+1)
    values = [ZR.random()] * num_secrets
    pc = get_pc(polycom_type, t)

    params = (t, n, p, num_secrets, values, pc)

    def _prog():
        loop.run_until_complete(havenpp_full(benchmark_router, params))

    benchmark(_prog)

async def havenpp_full(benchmark_router, params):
    
    t, n, p, num_secrets, secrets, pc = params


    dealer_id = 0
    avss_tasks = [None] * n

    sends, recvs, _ = benchmark_router(n)
    
    with ExitStack() as stack:
        avss_list = [None] * n
        for i in range(n):
            avss = our_avss(n, t, p, num_secrets, i, sends[i], recvs[i], pc)
            avss_list[i] = avss
            stack.enter_context(avss)
            if i == dealer_id:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, value=secrets))
            else:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, dealer_id=dealer_id))
            avss_tasks[i].add_done_callback(print_exception_callback)
        outputs = await asyncio.gather(
            *[avss_list[i].output_queue.get() for i in range(n)]
        )
        for task in avss_tasks:
            task.cancel()

