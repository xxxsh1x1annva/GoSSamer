import asyncio
import time
import logging
from GoSSamer.crypto.polynomial import polynomials_over

from GoSSamer.distribute.random_beacon import RandomBeacon
from GoSSamer.protocol.LongLive.dpss_ped_lt_batch import DPSS_PED_LT_BATCH
from GoSSamer.util.misc import print_exception_callback
import uvloop
import numpy as np
from GoSSamer.protocol.LongLive.poly_commit_const import PolyCommitConst, gen_pc_const_crs
from Crypto.Util import number
from phe import paillier
from phe.paillier import PaillierPublicKey, PaillierPrivateKey
import random

from pypairing import G1, ZR

# logger = logging.getLogger("benchmark_logger")
# # logger.setLevel(logging.ERROR)
# # Uncomment this when you want logs from this file.
# logger.setLevel(logging.INFO)

logger = logging.getLogger("benchmark_logger")
# logger.setLevel(logging.ERROR)
# Uncomment this when you want logs from this file.
logger.setLevel(logging.INFO)

console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(console_handler)

# # Configure root logger
logging.basicConfig(
    level=logging.ERROR,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('debug.log'),
        logging.StreamHandler()
    ]
)

# Configure benchmark logger
logger = logging.getLogger("benchmark_logger")
logger.setLevel(logging.ERROR)  # Set to DEBUG level

# Add console handler with custom format
# console_handler = logging.StreamHandler()
# console_handler.setFormatter(logging.Formatter('%(message)s'))
# logger.addHandler(console_handler)

# Add file handler for debug logs
# file_handler = logging.FileHandler('debug.log')
# file_handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
# logger.addHandler(file_handler)


def generate_prime_with_seed(seed, bits):

    random.seed(seed)
    
    def seeded_bytes(n):
        return bytes(random.getrandbits(8) for _ in range(n))
    
    while True:
        candidate = number.bytes_to_long(seeded_bytes(bits // 8))
        candidate |= (1 << (bits-1)) | 1
        if number.isPrime(candidate, 1e-6):
            return candidate

def generate_paillier_keypair_with_seed(seed, n_length=2048):
    p = generate_prime_with_seed(seed, n_length // 2)
    q = generate_prime_with_seed(seed + 1, n_length // 2)

    n = p * q
    
    public_key = PaillierPublicKey(n)
    private_key = PaillierPrivateKey(public_key, p, q)
    
    return public_key, private_key

def get_avss_params(ids):
    #from pypairing import G1, ZR
    from pypairing import Curve25519ZR as ZR, Curve25519G as G1
    g, h = G1.hash(b'g'), G1.hash(b'h') 
    n = len(ids)
    keypairs = [generate_paillier_keypair_with_seed(i) for i in range(n)]
    public_keys = {ids[i]:keypairs[i][0] for i in range(n)}
    private_keys = [keypairs[i][1] for i in range(n)]
    private_keys_dict = {ids[i]:private_keys[i] for i in range(n)}

    #public_keys, private_keys = [[keypairs[i][j] for i in range(n)] for j in range(2)]
    return g, h, public_keys, private_keys_dict

async def _run(peers, n, t, k, my_id, start_time, omega, dealer_id, batch_size, fault_flag): 
    

    benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
    
    print(f"--"*50)
    print(f"LongLive-dpss Experiment with n:{n}, t:{t}, batch_size:{batch_size}")

    t_prime = t
    n_prime = n
    d = k
    d_prime = k

    # pad batch_size 
    batch_size = batch_size + (batch_size % (t + 1))


    old_committee, new_committee = {}, {}
    old_committee['ids'], old_committee['t'], old_committee['degree'], old_committee['n'] = list(range(n)), t, d, n
    new_committee['ids'], new_committee['t'], new_committee['degree'], new_committee['n'] = list(range(n, n+n_prime)), t_prime, d_prime, n_prime
    ids = old_committee['ids'] + new_committee['ids']

    g, h, pks, sks, alpha = get_avss_params(old_committee['n'] + new_committee['n'])
    crs = gen_pc_const_crs(t, alpha=alpha, g=g, h=h)
    pc = PolyCommitConst(crs)

    poly = polynomials_over(ZR)
    polys = [poly([ZR.hash(str(i).encode()) for i in range(t)]) for _ in range(batch_size)]
    polys_hat = [poly([ZR.hash(str(i).encode()) for i in range(t)]) for _ in range(batch_size)]
    shares = [ [phi(id+1) for phi in polys] for id in old_committee['ids'] ]
    shares_hat = [ [phi(id+1) for phi in polys_hat] for id in old_committee['ids'] ]

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, 2*n, t, my_id) as runner:
        send, recv = runner.get_send_recv("LongLive-dpss")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
        benchmark_logger.info(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")

        with DPSS_PED_LT_BATCH(pks, sks[my_id], g, h, old_committee, new_committee, my_id, G1, ZR, send, recv, pc) as dpss:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)
            
            begin_time = time.time()
            if my_id in old_committee['ids']:
                dpss_task = asyncio.create_task(dpss.dpss(0, values=(shares[my_id],shares_hat[my_id]))) 
            elif my_id in new_committee['ids']:
                dpss_task = asyncio.create_task(dpss.dpss(0))
            
            # await adkg.output_queue.get()
            await dpss.output_queue.get()
            end_time = time.time()
            acss_time = end_time-begin_time
            print(f"DPSS output time: {acss_time}")
            bytes_sent = runner.node_communicator.bytes_sent
            print(f"Data sent at this tims: {round(bytes_sent/2**20,3)} Megabytes")
            

            if my_id in new_committee['ids'] or my_id in old_committee['ids']:
                try:
                    dpss_task.cancel()
                except:
                    logging.debug("Processed killed!")

            # final_time = time.time()
            # print(f"ACSS all nodes output time: {final_time-begin_time}")

            bytes_sent = runner.node_communicator.bytes_sent
            print(f"Total data sent: {round(bytes_sent/2**20,3)} Megabytes")
            print(runner.node_communicator.bytes_count)
            all_bws = process_bw(runner.node_communicator.bytes_count, n)
            for k,v in all_bws.items():
                print(f"Data Sent during {k} phase is {round((100*v)/bytes_sent,3)}%")
            print(f"--"*50)

def process_bw(raw,n):
    mvba_components = raw['BA0']
    for j in range(n):
        key = f'C-{j}'
        if key in raw:
            mvba_components += raw[key]
        key = f'BA{j}'
        if key in raw:
            mvba_components += raw[key]
    
    return {'ACSS': raw['CSS'], 
            'Consistency check': raw['CON'], 
            'MVBA': mvba_components}



if __name__ == "__main__":
    from scripts.dpss.config import HbmpcConfig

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
                HbmpcConfig.omega,
                HbmpcConfig.dealer_id,
                HbmpcConfig.batch_size,
                HbmpcConfig.fault_flag
            )
        )
    finally:
        loop.close()