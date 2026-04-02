


<p align="center">
  <img src="../assets/GoSSamer.png" alt="Logo" width="200"/>
</p>


# Geo-Distributed Evaluation on AWS

We introduce GoSSamer, a concretely efficient protocol suite that comprises an asynchronous complete secret sharing protocol (ACSS) and an asynchronous dynamic proactive secret sharing protocol (ADPSS).
Both GoSSamer-ACSS and GoSSamer-ADPSS achieve (1) lightweight computation with only finite-field arithmetic and hash functions, (2) asymptotically optimal, linear per-secret communication, (3) post-quantum security, and (4) the optimal resilience in the asynchronous networks.


## 🕹️ Environment Setup


### Required tools on AWS instances
1. Install `docker`.

2. Install `docker-compose`.

### Configuration

1. Generate the configuration files with appropriate parameters. Run `python config.py` or `python config_adpss.py`. 

2. Update the configuration files in AWS instances. Run `bash aws-pre_acss.txt` or `bash aws-pre_dpss.txt`


## 🕹️ Running tests

Run tests using the following command:

#### 💥  Asynchronous complete secret sharing
| Protocol | cmd |
|-----|-----|
| GoSSamer | ```bash aws_run_acss.txt scripts/acss/GoSSamer_acss-tutorial.py [node_num] [batch_size] GoSSamer-acss 1``` |
| SS24 | ```bash aws_run_acss.txt scripts/acss/ss24-tutorial.py [node_num] [batch_size] ss24 1```|
| hbACSS | ```bash aws_run_acss.txt scripts/acss/hbacss-tutotial.py [node_num] [batch_size] hbacss 1```| 



#### 💫 Asynchronous dynamic proactive secret sharing
| Protocol | cmd |
|-----|-----|
| GoSSamer | ```bash aws_run_dpss.txt scripts/dpss/GoSSamer_dpss-tutorial.py [node_num] [batch_size] GoSSamer-dpss 0``` |
| LongLive-Ped | ```bash aws_run_dpss.txt scripts/dpss/LongLive_ped-tutorial.py [node_num] [batch_size] LongLive-ped 0```|
| LongLive-KZG | ```bash aws_run_dpss.txt scripts/dpss/LongLive_kzg-tutorial.py [node_num] [batch_size] LongLive-kzg 0```| 


## 🕹️ Logs collection

Collect logs using the following command:

#### 💥  Asynchronous complete secret sharing

```bash aws-post_ACSS.txt [node_num] [batch_size] [scheme_name] 1```


#### 💫 Asynchronous dynamic proactive secret sharing

```bash aws-post_dpss.txt [node_num] [batch_size] [scheme_name] 0```
