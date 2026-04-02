<p align="center">
  <img src="assets/GoSSamer.png" alt="Logo" width="200"/>
</p>


# GoSSamer: Lightweight and Linear-Communication Asynchronous (Dynamic Proactive) Secret Sharing and the Applications

We introduce GoSSamer, a concretely efficient protocol suite that comprises an asynchronous complete secret sharing protocol (ACSS) and an asynchronous dynamic proactive secret sharing protocol (ADPSS).
Both GoSSamer-ACSS and GoSSamer-ADPSS achieve (1) lightweight computation with only finite-field arithmetic and hash functions, (2) asymptotically optimal, linear per-secret communication, (3) post-quantum security, and (4) the optimal resilience in the asynchronous networks.

## 🍀GoSSamer Implementation and Evaluation
In this repository, we implement GoSSamer-ACSS, GoSSamer-ADPSS, and SS24[1]. For benchmarking, we also reproduce LongLive[2], hbACSS[3], and Haven++[4]. 

Our code is built on top of open-source implementations, including:
- <https://github.com/sourav1547/adkg>
- <https://github.com/sourav1547/htadkg>
- <https://github.com/tyurek/hbACSS>
- <https://github.com/tyurek/dpss>
- <https://github.com/nicolas3355/AMPC>



## 🕹️ Environment Setup


### Required tools
1. Install `docker`.

2. Install `docker-compose`.
   
### Docker initiate
1. The image will need to be built  (this will likely take a while). Inside the `lightweight-adpss` folder run ```$ docker-compose build adkg```

2. Start a docker image by running ```$docker-compose run --rm adkg bash ```

### Running local tests

Start the instances using the following command:

#### 💥  Asynchronous complete secret sharing
| Protocol | cmd |
|-----|-----|
| GoSSamer | ```sh scripts/acss/launch-tmuxlocal.sh scripts/acss/GoSSamer_acss-tutorial.py [node_num] [batch_size] GoSSamer-acss 1``` |
| SS24 | ```sh scripts/acss/launch-tmuxlocal.sh scripts/acss/ss24-tutorial.py [node_num] [batch_size] ss24 1```|
| hbACSS | ```sh scripts/acss/launch-tmuxlocal.sh scripts/acss/hbacss-tutotial.py [node_num] [batch_size] hbacss 1```| 
| Haven++ | ```sh scripts/acss/launch-tmuxlocal.sh scripts/acss/havenpp-tutorial.py [node_num] [batch_size] haven 1```

#### 💫 Asynchronous dynamic proactive secret sharing
| Protocol | cmd |
|-----|-----|
| GoSSamer | ```sh scripts/dpss/launch-tmuxlocal.sh scripts/dpss/GoSSamer_dpss-tutorial.py [node_num] [batch_size] GoSSamer-dpss 0``` |
| LongLive-Ped | ```sh scripts/dpss/launch-tmuxlocal.sh scripts/dpss/LongLive_ped-tutorial.py [node_num] [batch_size] LongLive-ped 0```|
| LongLive-KZG | ```sh scripts/dpss/launch-tmuxlocal.sh scripts/dpss/LongLive_kzg-tutorial.py [node_num] [batch_size] LongLive-kzg 0```| 

For this basic test, by default our artifact supports 4, 7, 16, and 31 nodes. To evaluate with an arbitrary `node_num`, first, generate the corresponding configuration files using `gen_config.py`. We recommend testing under 4 nodes with a batch size of 32 for quicker results.

### Geo-distributed evaluation on AWS

Please refer to `aws/README.md` for more information.


## 🏆 Evaluation Results

### 💥 Asynchronous complete secret sharing
<div align=center><img src="assets/acss_tp1.png" width = 500></div>

> The <font color="FF8010">throughput</font> comparison in ACSS. <font color="FF8010">Throughput</font> is defined as the maximum number of secrets shared per second. 
<!-- > When varying the number of nodes at $n=10,16,22,28$. -->
<!-- >  lightweight schemes (left) achieve a <font color="FF8010">throughput</font> on the order of $10^3$ shares per second, whereas the commitment-based protocols (right) reach only $10$-$10^2$ shares per second.  -->

<div align=center><img src="assets/acss_runtime.png" width = 400></div>

> The <font color="2178B4">amortized runtime</font> comparison in ACSS. <font color="2178B4">Amortized runtime</font> is defined as the per-secret runtime. To capture the asymptotic performance of each scheme, we set the number of nodes to $n = 4,7,16,31,64$ and set the batch size to $n^2 \log n$. 
<!-- The results illustrate that GoSSamer-ACSS achieves 88.5-98.7\% reduction in <font color="2178B4">Amortized runtime</font> compared with hbACSS[3] and Haven++[4]. Among lightweight schemes, GoSSamer-ACSS outperforms SS24[1] by 2.6-27.3\%. -->

<div align=center><img src="assets/dpss_band.png" width = 500></div>

> The <font color="2EA12E">amortized bandwidth</font> usage comparison in ACSS. <font color="2EA12E">Amortized bandwidth</font> is defined as the total volume of data sent by all nodes, divided by the batch size. We also set the number of nodes to $n = 4,7,16,31,64$ and set the batch size to $n^2 \log n$. 
<!-- > The results indicate that Haven++[4], hbACSS[3], and GoSSamer-ACSS achieve asymptotically linear communication overhead with respect to $n$, whereas SS24[1] incurs a quadratic communication cost.  -->
<!-- Relative to hbACSS[3], GoSSamer-ACSS requires slightly more <font color="2EA12E">bandwidth</font> (15.1~KB vs. 11.5~KB at $n=16$). However, our solution is computationally lightweight and removes the trusted-setup assumption of hbACSS[3]. Concretely, at $n=31$, hbACSS[3] reduces <font color="2EA12E">bandwidth</font> usage by 30.8\% but prolongs computation time by 353.5\% compared with GoSSamer-ACSS. -->


### 💫 Asynchronous dynamic proactive secret sharing
<div align=center><img src="assets/dpss_tp1.png" width = 500></div>

> The <font color="FF8010">throughput</font> comparison of ADPSS, measured with the number of nodes in each committee set to $n=10,16,22,28$
<!-- > . <font color="FF8010">Throughput</font> is defined as the maximum number of secrets shared per second.  -->
<!-- > When varying the number of nodes at $n=10,16,22,28$, GoSSamer achieves 14-26$\times$ more <font color="FF8010">throughput</font> compared to LongLive-KZG[2], and 27-48$\times$ compared to LongLive-Ped[2]. -->


<div align=center><img src="assets/dpss_runtime.png" width = 400></div>

> The <font color="2178B4">amortized runtime</font> comparison of ADPSS, measured with the number of nodes in each committee set to $n=4,7,16,31$ and the batch size set to $n^2\log{n}$. 
<!-- > The results demonstrate that GoSSamer achieves significantly lower runtime than other implementations, with overhead ranging from only 14.2-27.1\% of LongLive-KZG, and 7.3-13.3\% of LongLive-Ped.  -->


<div align=center><img src="assets/dpss_band.png" width = 500></div>

> The <font color="2EA12E">amortized bandwidth</font> usage comparison of ADPSS, measured with the number of nodes in each committee set to $n=4,7,16,31$ and the batch size set to $n^2\log{n}$. 
<!-- > . Both the number of nodes and batch sizes are configured identically to Fig.~\ref{fig: dpss eval}(b). The results illustrate that GoSSamer incurs relatively low communication cost, followed by LongLive-Ped and LongLive-KZG. Specifically, the bandwidth in GoSSamer is only 44.2\% of LongLive-KZG and 80.0\% of LongLive-Ped at $n=31$. -->

### 🔈 Key resharing in distributed key management

<div align=center><img src="assets/dpss_tp.png" width = 500></div>

> The <font color="FF8010">throughput</font>-<font color="2178B4">latency</font> trade-off in key resharing. <font color="FF8010">Throughput</font> is defined as the maximum number of keys shared per second. <font color="2178B4">Latency</font> is the end-to-end runtime. The results demonstrate that the lightweight protocol achieves strong performance under batched operation. Specifically, GoSSamer achieves a peak <font color="FF8010">throughput</font> of $2.0 \times 10^3$ keys/s with a low <font color="2178B4">latency</font> of 10.03s at $n=10$.



## 🕹️ Reference
[1] Shoup, Victor, and Nigel P. Smart. "Lightweight asynchronous verifiable secret sharing with optimal resilience." Journal of Cryptology 37.3 (2024): 27.

[2] Yurek, Thomas, et al. "Long live the honey badger: Robust asynchronous {DPSS} and its applications." 32nd USENIX Security Symposium (USENIX Security 23). 2023.

[3] Yurek, Thomas, et al. "hbACSS: How to Robustly Share Many Secrets." 29th Annual Network and Distributed System Security Symposium, NDSS 2022. The Internet Society, 2022.

[4] Alhaddad, Nicolas, Mayank Varia, and Ziling Yang. "Haven++: Batched and Packed Dual-Threshold Asynchronous Complete Secret Sharing with Applications." IACR Communications in Cryptology 1.4 (2025).
