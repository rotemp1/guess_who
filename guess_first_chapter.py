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
        ip_dict = {"ip":ip}
        with open(self.file_path, "rb") as f:
            pcapng = dpkt.pcapng.Reader(f)
            for ts, packet in pcapng:
                eth = dpkt.ethernet.Ethernet(packet)
                ip_field = eth.data
                src_ip = du.inet_to_str(ip_field.src)
                dst_ip = du.inet_to_str(ip_field.dst) 
                if src_ip == ip:
                    ip_dict =  {"ip":ip, "mac":mac_to_str(eth.src), "ttl":ip_field.ttl}
                    if isinstance(ip_field.data, dpkt.icmp.ICMP):
                        icmp = ip_field.data
                        ip_dict["icmp.code"] = icmp.code
                        ip_dict["icmp.data"] = icmp.data
                        ip_dict["icmp"] = icmp
                    if ip_field.p ==dpkt.ip.IP_PROTO_TCP:
                        tcp = ip_field.data
                        ip_dict["tcp.sport"] = tcp.sport
                        ip_dict["tcp.dport"] = tcp.dport
                        ip_dict["tcp"] = tcp
                    elif ip.p == dpkt.ip.IP_PROTO_UDP:
                        udp = ip_field.data
                        ip_dict["udp.sport"] = udp.sport
                        ip_dict["udp.dport"] = udp.dport
                        ip_dict["udp"] = udp
                if dst_ip == ip:
                    ip_dict["mac"] = mac_to_str(eth.dst)
        return ip_dict

    def guess_os(self, device_info):
        """returns a guessed OS for this device"""
        if "ttl" not in device_info:
            if "icmp" in device_info:
                #also windows start with abc.. and linux does not
                #icmp_data = device_info["icmp"][4:]
                if len(device_info["icmp"]) ==40:
                    return "windows"
                if len(device_info["icmp"]) == 64:
                    return "linux or mac"
            else:
                return "unknown"

            return "unknown"
        if device_info["ttl"] == 64:
            return "linux or mac"
        if device_info["ttl"] == 128:
            return "windows"
        if "icmp" in device_info:
            if len(device_info["icmp"]) ==40:
                return "windows"
            if len(device_info["icmp"]) == 64:
                return "linux or mac"
        return "unknown"
    def get_service(self, mini_dict):
        """return whether are you a client or a server"""
        if "tcp" in mini_dict:
            if mini_dict["tcp.sport"] < 10000:
                return "server"
            else:
                return "client"
        if "udp" in mini_dict:
            if mini_dict["udp.sport"] < 10000:
                return "server"
            else:
                return "client"
        else:
            return "unknown"
        


    def get_info(self):
        info_ls = []
        ips_ls = self.get_ips()
        for ip in ips_ls:
            mini_dict = self.get_info_ny_ip(ip)
            vendor = self.get_url_from_mac(mini_dict["mac"])
            #get who am i - server or client
            mini_dict["service"]  = self.get_service(mini_dict)
            if vendor == -1:
                vendor = "none"
            mini_dict["vendor"] = vendor
            info_ls.append(mini_dict)
        return info_ls
    



    #def __repr__(self):
    #    pass

    def __str__(self):
        pass



chapter_one = AnalizeNetwork('pcap-03.pcapng')
ip_ls = chapter_one.get_ips()
infos = chapter_one.get_info()
for info in infos:
    print(info)
for ip in ip_ls:
    info = chapter_one.get_info_ny_ip(ip)
    print(f"{ip}, OS is most possibly {chapter_one.guess_os(info)}")
