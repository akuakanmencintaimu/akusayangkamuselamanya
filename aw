RUN

LINUX
sudo apt install python3-scapy 
sudo python3 wifi_snoop.py -i wlan0 --spoof auto

sudo python3 wifi_snoop.py -i eth0 --spoof auto -g 192.168.18.1

WINDOWS
INSTALL NPCAP
python wifi_snoop.py --spoof 192.168.1.0/24 -g 192.168.1.1
