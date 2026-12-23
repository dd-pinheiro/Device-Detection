# Caso esteja utilizando a IDE Pycharm, importe as bibliotecas scapy.layers.12 e scapy.sendrecv para importar os m[odulos ARP, Ether e srp.
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp
import json
from datetime import datetime
from time import sleep
import pandas as pd
import sys

# Caso esteja utilizando a IDE Visual Studio, import os módulos do scapy da seguinte forma:
#from scapy.all import ARP, ETHER, srp

#Cores
lista_cores = ['\033[91m', #Vermelho
'\033[92m', #Verde
'\033[93m', #Amarelo
'\033[1m', #Negrito
'\033[0m',] #Finaliza a cor

try:
    while True:
        escolha = input(f""" Selecione uma opção:
        {lista_cores[3]}[0]{lista_cores[4]} - Selecionar um arquivo em formato xlsx para realizar a Leitura dos hosts confiáveis. O arquivo deve conter duas colunas nomeadas de IP e MAC.
        {lista_cores[3]}[1]{lista_cores[4]} - Encerra o programa.
        > """)[0] #Define a escolha do usuário.
        if escolha in "0":
            planilha = input(
                f'{lista_cores[3]}Define o caminho do arquivo e nome+extensão(xlsx, xlsm, xls) contêm os dispositivos confiáveis: {lista_cores[4]}')
            print(f'\n' * 2)
            df = pd.read_excel(planilha)  # Define a planilha
            trusted_devices = dict(
                zip(df["IP"], df["MAC"]))  # Cria o dicionário mapeando a coluna de IP para a coluna de MAC
            # O formato ficará da forma:
            # trusted_devices = {"192.168.3.1": "hostname ou MACADDRESS","192.168.3.114": "hostname ou MACADDRESS"}
            break
        elif escolha in "1":
            print(f"{lista_cores[3]}Encerrando o programa...{lista_cores[4]}")
            sys.exit()
        else:
            print(f"{lista_cores[0]}Valor incorreto informado. Tente novamente.{lista_cores[4]}")
            print(f'\n' * 2)
    print(f'\n' * 2)


    """if escolha in "0": #Checa novamente se a escolha do usuário foi "0"
        planilha = input(f'{lista_cores[3]}Define o caminho do arquivo e nome+extensão(xlsx, xlsm, xls) contêm os dispositivos confiáveis: {lista_cores[4]}')
        print(f'\n' * 2)
        df = pd.read_excel(planilha)  # Define a planilha
        trusted_devices = dict(zip(df["IP"], df["MAC"])) #Cria o dicionário mapeando a coluna de IP para a coluna de MAC
        #O formato ficará da forma:
        # trusted_devices = {"192.168.3.1": "hostname ou MACADDRESS","192.168.3.114": "hostname ou MACADDRESS"}"""
    #Solicita a rede para realizar o scan.
    input_rede = input(
        f'{lista_cores[3]}Defina a rede que deseja realizar o scan:\n(Ex: 192.168.0.1/24)\n> {lista_cores[4]}')
    print(f'\n' * 2)

except Exception as err:
    print(f"{lista_cores[0]}Erro ao executar o programa:\n{err}{lista_cores[4]}")
    sys.exit()
except KeyboardInterrupt:
    print(f"{lista_cores[0]}\nExecução do programa cancelada.{lista_cores[4]}")
    sys.exit()


def scan(rede):
    arp_protocol = ARP(pdst=rede) #A classe pdsf descobre o MAC address através de um IP na mesma LAN. Trabalha na camada 2
    ether = Ether(dst="FF:FF:FF:FF:FF:FF") #Faz um broadcast a procura do MAC address na rede especificada. Trabalha na camada 3.
    pacote = ether / arp_protocol #O frame Ethernet encapsula o Pacote ARP.

    #Envia dados e recebe respostas
    resultado = srp(pacote, timeout=3, verbose=0)[0] #Envia pacotes com um timeout de 2 segundos; define o output para 1. Pega somente o item do index 0, que é o mais importante para nós.

    devices = [] #Essa lista armazena dicionários com IP e MAC address dos dispositivos da rede.
    for e, r in resultado:
        devices.append({
            'IP': r.psrc, #Guarda o IP de origem da ARP Reply
            'MAC': r.hwsrc #Guarda o MAC de origem da ARP Reply
        })

    #devices.append({'IP': '192.168.3.166',
                    #'MAC': 'AA:FF:DD:EE:CC:XX'}) #Utilizada para teste, caso não queira utilizá-lá, comente com uma hashtag '#'

    return devices


def ARPSpoofing(devices):
    """Função criada para checar se há possíveis ARP spoofing na rede."""
    dvs = {}

    for device in devices:
        mac = device["MAC"].strip().lower().replace("-", ":")
        if mac not in dvs:
            dvs[mac] = []

        dvs[mac].append(device["IP"])

    return {mac: ips for mac, ips in dvs.items() if len(ips) > 1} #Retorna o MAC address e os IPs que estão com o mesmo MAC address.


#Função para detectar dispositivos novos e desconhecidos.
def detect_notrust(devices2):
    """Faz uma varredura na rede e detecta os dispositivos que não estão na variável trusted_devices (base de dados que contêm os IPs e MAC's confiáveis)"""
    unknown = []
    for dev in devices2:
        ip = dev['IP']
        mac = dev['MAC']
        if ip not in trusted_devices and mac not in trusted_devices:
            unknown.append(dev)

    return unknown


def relatorio(resultados_dispositivos):
    arquivo = f"network_unknown_devices{datetime.now().strftime("%Y-%m-%d %H-%M-%S")}.json"

    #Abre o arquivo em formato json para salvar os dados estruturados.
    with open(arquivo, 'w') as f:
        json.dump(resultados_dispositivos, f, indent=4) #Escreve um objeto Python em um arquivo com o formato json.
        print(f'\n\n{lista_cores[1]}[+] Relatório salvo em {arquivo}{lista_cores[4]}')


def main():
    #Execução do código
    found_devices = scan(input_rede) #Pega os hosts encontrados na rede.
    new_devices = detect_notrust(found_devices)# Pega os dispositivos escaneados e verifica se eles estão na planilha de dispositivos confiáveis.

    print(f'{lista_cores[3]}[!]Escaneando rede local...\n{lista_cores[4]}')
    print("\n\n")
    sleep(2)

    ########### Comente essas próximas 5 linhas para não mostrar o output de todos os hosts na rede local ###########
    print(f'{lista_cores[2]}IPs encontrados na rede local...\n{lista_cores[4]}')
    for disp in found_devices:
        print(f"{lista_cores[2]}\t* {disp['IP']} - {disp['MAC']}{lista_cores[4]}")
        sleep(1)
    sleep(2)
    print('\n\n')

    ######## Mostra dispositivos com MAC addresses iguais na rede
    duplicados = ARPSpoofing(found_devices)
    print(f"{lista_cores[3]}[!]Verificando se ha MAC addresses duplicados (ARP Spoofing){lista_cores[4]}")
    sleep(1)
    if duplicados:
        for mac, ips in duplicados.items():
             print(f"\033[1;31m \t* MAC {mac} aparece nos IPs {', '.join(ips)}\033[m")
    else:
        print(f"{lista_cores[1]}\t[-] Nenhum MAC duplicado encontrado.{lista_cores[4]}")
    sleep(2)
    print('\n\n')



    print(f'{lista_cores[3]}[!]Verificando a existência de IPs desconhecidos...{lista_cores[4]}')
    sleep(2)

    if new_devices: #Caso seja verdadeiro (pelo menos um dispositivo encontrado) ele entrará nessa condição
        print(f"{lista_cores[0]}\t[!] Dispositivos não reconhecidos foram encontrados na rede:{lista_cores[4]}")
        for devs in new_devices:
            print(f"{lista_cores[0]}\t\t* {devs['IP']} - {devs['MAC']}{lista_cores[4]}")
        relatorio(new_devices)

    else: #Caso não encontre nenhum dispositivo, ele entrará nesta condição.
        print(f"{lista_cores[1]}[+] Nenhum dispositivo desconhecido encontrado.{lista_cores[4]}")


if __name__ == "__main__":
    main()