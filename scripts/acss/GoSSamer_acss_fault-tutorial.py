import asyncio
import time
import logging
import uvloop
import numpy as np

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

async def _run(peers, n, t, k, my_id, start_time, field, omega, dealer_id, batch_size):
    
    from GoSSamer.protocol.GoSSamer_acss import Gossamer_acss

    benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
    
    print(f"--"*50)
    print(f"GoSSamer-acss Experiment with fault with n:{n}, t:{t}, batch_size:{batch_size}")

    class BadDealer(Gossamer_acss):

        def _get_dealer_msg(self, values):

            fault_n = range(t)
            fault_k = range(n)

            def _pad_values_to_group(values, group_size, field):
                """
                Pad the values list with zeros so its length becomes a multiple of group_size.
                """
                padding = (-len(values)) % group_size
                if padding > 0:
                    values += [field(0)] * padding
                return values
            
            group_size = self.group_size 
            values = _pad_values_to_group(values, group_size, self.field)
            
            m = len(values) // group_size

            polynomials = []

            for i in range(m):
                
                # Extract the group of t+1 secrets ai
                ai = values[i * group_size:(i + 1) * group_size]
                logger.debug(f'the {i}-th group of secrets: {ai}')
            

                Ax0 = self.poly.interpolate([(i + 1, ai[i]) for i in range(group_size)])
                

                Axy = self.poly_bi.random_bi(degree_x = self.t, degree_y=self.t, x_poly_0=Ax0)
                logger.debug(f"the {i}-th bivariate polynomial: {Axy.coeffs}")

                polynomials.append(Axy)
                self.Axy.append(Axy)
            
            self.Exy = self.poly_bi.random_bi(degree_x = self.t, degree_y=self.t)
            polynomials.append(self.Exy)

            
            for i in range(self.n):
                logger.debug(f"=== as node {self.my_id}, shares_send to node {i} or {self.receiver_ids[i]}===")
                for k in range(self.n):
                    logger.debug(f'{self.Exy(k + 1, i + 1)}')
            

            smd_msg = [] # k in [n], i in [n]
            for k in range(self.n):
                smd_msg_for_k = []
                for i in range(self.n):
                    if i in fault_n and k in fault_k:
                        dealer_msg_for_k_point = [field.random()] * (len(polynomials))
                    else:
                        dealer_msg_for_k_point = [poly(k + 1, i + 1) for poly in polynomials]
                    logger.debug(f'k = {k}, i = {i}, dealer_ms = {dealer_msg_for_k_point}')
                    smd_msg_for_k.append(self.serial.serialize_fs_GFElement(dealer_msg_for_k_point))
                smd_msg.append(smd_msg_for_k)

            return smd_msg

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, n, t, my_id) as runner:
        send, recv = runner.get_send_recv("GoSSamer-acss")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
        benchmark_logger.info(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")
        
 
        with (BadDealer if my_id == dealer_id else Gossamer_acss)(n, t, my_id, send, recv, field, omega, range(n), batch_size) as acss:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)
            
            begin_time = time.time()
            if my_id == dealer_id:
                acss_task = asyncio.create_task(acss.acss(0, values=[field.random() for _ in range(batch_size)]))
            else:
                acss_task = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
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
    return {'Other': raw['CSS'], 'RBC': raw['RBC'], 'SMD':raw['SMD']}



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
                HbmpcConfig.field,
                HbmpcConfig.omega,
                HbmpcConfig.dealer_id,
                HbmpcConfig.batch_size,
                HbmpcConfig.fault_flag
            )
        )
    finally:
        loop.close()