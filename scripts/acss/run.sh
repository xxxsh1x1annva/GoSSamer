

declare -A params=(
    ["4"]=32
    ["7"]=147
    ["16"]=1020
    ["31"]=4807
    ["64"]=24596
)


for n in "${!params[@]}"; do
    B=${params[$n]}
    
    echo "Running experiment with n=$n, B=$B"
    

    #sh scripts/acss/launch-tmuxlocal.sh scripts/acss/GoSSamer_acss-tutorial.py $n $B GoSSamer-acss 0
    sh scripts/acss/launch-tmuxlocal.sh scripts/acss/havenpp-tutorial.py $n $B haven 0
    

    wait
    
    sleep 5
done
