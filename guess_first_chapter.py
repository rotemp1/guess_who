import dpkt
import socket
import requests
from dpkt.utils import mac_to_str
import dpkt.utils as du
#constats fields



class AnalizeNetwork:
    def __init__(self, pcap_path):
        self.file_path = pcap_path

    def get_ips(self):
        ips_ls = []
        with open(self.file_path, "rb") as f:
            pcapng = dpkt.pcapng.Reader(f)
            for ts, packet in pcapng:
                eth = dpkt.ethernet.Ethernet(packet)
                ip = eth.data
                src_ip = socket.inet_ntoa(ip.src)
                dst_ip = socket.inet_ntoa(ip.dst)
                ips_ls.append(src_ip)
                ips_ls.append(dst_ip)
        ips_ls.sort()
        real_ls = [ips_ls[0]]
        for ip in ips_ls:
            if real_ls[-1]!=ip:
                real_ls.append(ip)
        return real_ls

    
    def get_macs(self):
        macs_ls = []
        with open(self.file_path, "rb") as f:
            pcapng = dpkt.pcapng.Reader(f)
            for ts, packet in pcapng:
                eth = dpkt.ethernet.Ethernet(packet)
                mac_in_bytes = eth.src
                mac_str = mac_to_str(mac_in_bytes)
                macs_ls.append(mac_str)
                mac_dts_str = mac_to_str(eth.dst)
                macs_ls.append(mac_dts_str)
        macs_ls.sort()
        real_ls = [macs_ls[0]]
        for mac in macs_ls:
            if real_ls[-1]!=mac:
                real_ls.append(mac)
        return real_ls
        
    def get_url_from_mac(self, mac):
        url = "https://api.macvendors.com/"
        response = requests.get(url+mac)
        if response.status_code != 200:
            return -1
        return response.content.decode()
    
    def get_info_by_mac(self, mac):
        ans_dict = {}
        with open(self.file_path, "rb") as f:
            pcapng = dpkt.pcapng.Reader(f)
            for ts, packet in pcapng:
                eth = dpkt.ethernet.Ethernet(packet)
                src_mac = mac_to_str(eth.src)
                dst_mac = mac_to_str(eth.dst)
                if src_mac == mac:
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = socket.inet_ntoa(eth.data.src)
                        ans_dict =  {"mac":mac, "ip":ip}
                    elif isinstance(eth.data, dpkt.arp.ARP):
                        ip = socket.inet_ntoa(eth.data.spa)
                        ans_dict =  {"mac":mac, "ip":ip}
                    else:
                        ans_dict =  {"mac":mac, "ip":"unknown"}
                if dst_mac == mac:
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = socket.inet_ntoa(eth.data.dst)
                        ans_dict =  {"mac":mac, "ip":ip}
                    elif isinstance(eth.data, dpkt.arp.ARP):
                        ip = socket.inet_ntoa(eth.data.spa)
                        ans_dict =  {"mac":mac, "ip":ip}
                    else:
                        ans_dict =  {"mac":mac, "ip":"unknown"}
        return ans_dict


    def get_info_ny_ip(self, ip):
        ip_dict = {}
        with open(self.file_path, "rb") as f:
            pcapng = dpkt.pcapng.Reader(f)
            for ts, packet in pcapng:
                eth = dpkt.ethernet.Ethernet(packet)
                src_ip = eth.data.src
                dst_ip = eth.data.dst
                if src_ip == ip:
                    ip_dict =  {"ip":ip, "mac":mac_to_str(eth.src)}
                if dst_ip == ip:
                    ip_dict =  {"ip":ip, "mac":mac_to_str(eth.dst)}
        return ip_dict
    def get_info(self):
        info_ls = []
        macs_ls = self.get_macs()
        for mac in macs_ls:
            mini_dict = self.get_info_by_mac(mac)
            vendor = self.get_url_from_mac(mac)
            if vendor == -1:
                vendor = "none"
            mini_dict["vendor"] = vendor
            info_ls.append(mini_dict)
        return info_ls



    #def __repr__(self):
    #    pass

    def __str__(self):
        pass



chapter_one = AnalizeNetwork('pcap-00.pcapng')
ans = chapter_one.get_info()
for dc in ans:
    print(dc)
