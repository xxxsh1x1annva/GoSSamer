import asyncio
import time
import logging
import uvloop
import numpy as np

logger = logging.getLogger("benchmark_logger")

logger.setLevel(logging.INFO)

import GoSSamer.protocol.Havenpp.poly_commit_log as pc_bullet
import GoSSamer.protocol.Havenpp.haven_batch_proof as pc_havenpp
from GoSSamer.protocol.Havenpp.haven_batch_proof import PolynomialCommitment

from contextlib import ExitStack
from GoSSamer.protocol.Havenpp.havenpp import our_avss
from GoSSamer.protocol.Havenpp.haven_polynomial import get_omega
from GoSSamer.util.misc import print_exception_callback
from GoSSamer.protocol.Havenpp.betterpairing import G1, ZR 


def get_pc(t):
    n = 3 * t + 1

    pc = None
    omega = None
    com = None
    omegas = pc_havenpp.get_all_roots_of_unity(n)

    
    crs = pc_bullet.gen_crs(n)
    pc = pc_bullet.PolyCommitLog(crs=crs, omegas=omegas, degree_max=t)
    com = PolynomialCommitment.BULLET_PROOFS

    return pc_havenpp.HavenPolyCommit(pc, com)


async def _run(peers, n, t, k, my_id, start_time, dealer_id, batch_size, fault_flag):
    
    pc = get_pc(t)
    p = (n - (t+1))
    
    
    print(f"--"*50)
    print(f"acss Experiment with no fault with n:{n}, t:{t}, batch_size:{batch_size}")

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, n, t, my_id) as runner:
        send, recv = runner.get_send_recv("havenpp")
        logging.debug(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )

        secrets = [ZR.random() for b in range(batch_size)]

   
 
        with our_avss(n, t, p, batch_size, my_id, send, recv, pc) as acss:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)
            
            begin_time = time.time()
            
            if my_id == dealer_id:
                acss_task = asyncio.create_task(acss.avss(0, value=secrets, dealer_id=dealer_id))
            else:
                acss_task = asyncio.create_task(acss.avss(0, dealer_id=dealer_id))
            # await adkg.output_queue.get()
            await acss.output_queue.get()
            end_time = time.time()
            acss_time = end_time-begin_time
            print(f"ACSS output time: {acss_time}")
            bytes_sent = runner.node_communicator.bytes_sent
            print(f"Data sent at this tims: {round(bytes_sent/2**20,3)} Megabytes")

            await acss_task

            try:
                acss_task.cancel()
            except:
                logging.debug("Processed killed!")

            final_time = time.time()
            print(f"ACSS all nodes output time: {final_time-begin_time}")
            
        bytes_sent = runner.node_communicator.bytes_sent
        print(f"Total data sent: {round(bytes_sent/2**20,3)} Megabytes")
        all_bws = process_bw(runner.node_communicator.bytes_count)
        for k,v in all_bws.items():
            print(f"Data Sent during {k} phase is {round((100*v)/bytes_sent,3)}%")
        print(f"--"*50)
        

def process_bw(raw):
    return {'RBC': raw['RBC'], 'AVID': raw['VID'], 'OTHER':raw['VSS']}



if __name__ == "__main__":
    from scripts.acss.config import HbmpcConfig

    HbmpcConfig.load_config()


    
    loop = uvloop.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(
            _run(
                HbmpcConfig.peers,
                HbmpcConfig.N,
                HbmpcConfig.t,
                HbmpcConfig.k,
                HbmpcConfig.my_id,
                HbmpcConfig.time,
                HbmpcConfig.dealer_id,
                HbmpcConfig.batch_size,
                HbmpcConfig.fault_flag
            )
        )
    finally:
        loop.close()