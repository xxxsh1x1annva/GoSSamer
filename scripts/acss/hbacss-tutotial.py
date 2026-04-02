import asyncio
import time
import logging
import uvloop
import numpy as np

logger = logging.getLogger("benchmark_logger")

logger.setLevel(logging.INFO)


from GoSSamer.protocol.hbacss.hbacss_avid import BadDealer, Hbacss1
from GoSSamer.protocol.hbacss.poly_commit_const import PolyCommitConstDL as PolyCommitConst
from GoSSamer.protocol.hbacss.poly_commit_const import gen_pc_const_dl_crs as gen_pc_const_crs
from pypairing import G1, ZR


def get_avss_params(n, G1):
    alpha = ZR.hash(str(100).encode())
    g, h = G1.hash(b'g'), G1.hash(b'h') 
    public_keys, private_keys = [None] * n, [None] * n
    for i in range(n):
        private_keys[i] = ZR.hash(str(i).encode())
        public_keys[i] = pow(g, private_keys[i])
    return g, h, public_keys, private_keys, alpha


async def _run(peers, n, t, k, my_id, start_time, dealer_id, batch_size, fault_flag):
    
    g, h, pks, sks, alpha = get_avss_params(n, G1)
    crs = gen_pc_const_crs(t, alpha=alpha, g=g)
    pc = PolyCommitConst(crs)
    
    print(f"--"*50)
    if fault_flag:
        print(f"acss Experiment with fault with n:{n}, t:{t}, batch_size:{batch_size}")
    else:
        print(f"acss Experiment with no fault with n:{n}, t:{t}, batch_size:{batch_size}")

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, n, t, my_id) as runner:
        send, recv = runner.get_send_recv("hbacss")
        logging.debug(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )

        secrets = [ZR.random() for b in range(batch_size)]
   
 
        with (BadDealer if my_id == dealer_id and fault_flag else Hbacss1)(pks, sks[my_id], g, h, range(n), t, my_id, G1, ZR, send, recv, pc, client_mode=False) as acss:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)
            
            begin_time = time.time()
            
            if my_id == dealer_id:
                acss_task = asyncio.create_task(acss.avss(0, values=secrets))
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