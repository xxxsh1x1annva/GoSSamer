import sys 
import os
from phe import paillier 
import json

n = int(sys.argv[1])
t = int(sys.argv[2])
k = int(sys.argv[3])

# 生成所有节点的密钥对
keypairs = [paillier.generate_paillier_keypair() for _ in range(2*n+2)]
# 创建公钥字典，键为节点ID
public_keys = {str(i): {
    "n": str(keypairs[i][0].n)  # 将大整数转换为字符串
} for i in range(2*n+2)}

header = "{\n"
header += f"\t\"N\":{n},\n"
header += f"\t\"t\":{t},\n"
header += f"\t\"k\":{k},\n"

peers = "\t\"peers\": [\n"
for i in range(2 * n + 1):
    peers += f"\t\t\"0.0.0.0:{13000+i}\",\n"
peers += f"\t\t\"0.0.0.0:{13000+2*n+1}\"\n"

footer = "\t]\n}"


public_keys_str = "\t\"public_keys\": " + json.dumps(public_keys, indent=2).replace("\n", "\n\t") + ",\n"


path = f"LongLive_ht_{n}"
if not os.path.exists(path):
    os.makedirs(path)

for i in range(2*n+2):
    file_name = path+f"/local.{i}.json"
    with open(file_name, "w") as ofile:
        private_key = {
            "p": str(keypairs[i][1].p),
            "q": str(keypairs[i][1].q)
        }
        private_key_str = f"\t\"private_key\": {json.dumps(private_key, indent=2).replace('\\n', '\\n\\t')},\n"
        
        config = (
            header + 
            f"\t\"my_id\": {i},\n" + 
            peers +
            public_keys_str +
            private_key_str +
            "}"
        )
        ofile.write(config)