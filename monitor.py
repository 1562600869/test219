#!/usr/bin/env python3
import socket
import struct
import argparse
import time
import csv
import os
import sys
from collections import defaultdict, deque, OrderedDict
import threading

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_8021Q = 0x8100
MAX_CONNECTIONS = 10000

ICMP_PROTO = 1
TCP_PROTO = 6
UDP_PROTO = 17

class NetworkMonitor:
    def __init__(self, interface=None, filter_ip=None, output_file=None):
        self.interface = interface
        self.filter_ip = filter_ip
        self.output_file = output_file
        
        self.running = True
        self.lock = threading.Lock()
        
        self.protocol_bytes = defaultdict(int)
        self.protocol_bytes_prev = defaultdict(int)
        self.ip_bytes = defaultdict(int)
        self.active_connections = set()
        
        self.tcp_connections = OrderedDict()
        self.connection_start_times = OrderedDict()
        
        self.syn_counts = defaultdict(lambda: defaultdict(int))
        self.port_scan_tracker = defaultdict(lambda: {'ports': set(), 'timestamps': []})
        
        self.start_time = time.time()
        self.packet_count = 0
        
    def parse_ethernet_frame(self, data):
        dest_mac, src_mac, proto = struct.unpack('!6s6sH', data[:14])
        dest_mac = self.format_mac(dest_mac)
        src_mac = self.format_mac(src_mac)
        proto = socket.htons(proto)
        payload = data[14:]
        
        if proto == ETH_P_8021Q:
            tci, inner_proto = struct.unpack('!HH', payload[:4])
            inner_proto = socket.htons(inner_proto)
            return dest_mac, src_mac, inner_proto, payload[4:]
        
        return dest_mac, src_mac, proto, payload
    
    def format_mac(self, bytes_addr):
        return ':'.join(f'{b:02x}' for b in bytes_addr)
    
    def parse_ip_header(self, data):
        version_header_length = data[0]
        version = version_header_length >> 4
        header_length = (version_header_length & 0x0F) * 4
        
        ttl, proto, src, target = struct.unpack('!8xBB2x4s4s', data[:20])
        src_ip = socket.inet_ntoa(src)
        target_ip = socket.inet_ntoa(target)
        
        return version, header_length, ttl, proto, src_ip, target_ip, data[header_length:]
    
    def parse_tcp_segment(self, data):
        src_port, dest_port, sequence, acknowledgment, offset_reserved_flags = struct.unpack('!HHLLH', data[:14])
        offset = (offset_reserved_flags >> 12) * 4
        
        flag_urg = (offset_reserved_flags & 32) >> 5
        flag_ack = (offset_reserved_flags & 16) >> 4
        flag_psh = (offset_reserved_flags & 8) >> 3
        flag_rst = (offset_reserved_flags & 4) >> 2
        flag_syn = (offset_reserved_flags & 2) >> 1
        flag_fin = offset_reserved_flags & 1
        
        return src_port, dest_port, sequence, acknowledgment, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data[offset:]
    
    def parse_udp_segment(self, data):
        src_port, dest_port, size = struct.unpack('!HH2xH', data[:8])
        return src_port, dest_port, size, data[8:]
    
    def parse_icmp_packet(self, data):
        icmp_type, code, checksum = struct.unpack('!BBH', data[:4])
        return icmp_type, code, checksum, data[4:]
    
    def detect_syn_flood(self, src_ip, current_time):
        second_ts = int(current_time)
        
        self.syn_counts[second_ts][src_ip] += 1
        
        two_seconds_ago = second_ts - 2
        for ts in list(self.syn_counts.keys()):
            if ts <= two_seconds_ago:
                del self.syn_counts[ts]
        
        current_count = self.syn_counts[second_ts][src_ip]
        if current_count > 100:
            return True, current_count
        return False, current_count
    
    def detect_port_scan(self, src_ip, dest_port, current_time):
        tracker = self.port_scan_tracker[src_ip]
        
        ten_seconds_ago = current_time - 10
        recent_ports = [(p, t) for p, t in zip(tracker['ports'], tracker['timestamps']) if t > ten_seconds_ago]
        
        if recent_ports:
            tracker['ports'] = set(p for p, _ in recent_ports)
            tracker['timestamps'] = [t for _, t in recent_ports]
        
        tracker['ports'].add(dest_port)
        tracker['timestamps'].append(current_time)
        
        if len(tracker['ports']) > 20:
            return True, len(tracker['ports'])
        return False, len(tracker['ports'])
    
    def update_tcp_connection(self, src_ip, src_port, dest_ip, dest_port, flags, current_time):
        conn_key = f"{src_ip}:{src_port}-{dest_ip}:{dest_port}"
        reverse_key = f"{dest_ip}:{dest_port}-{src_ip}:{src_port}"
        
        flag_syn, flag_ack, flag_fin, flag_rst = flags
        
        if conn_key in self.tcp_connections:
            self.tcp_connections.move_to_end(conn_key)
            state = self.tcp_connections[conn_key]
            if state == 'SYN_SENT' and flag_ack and flag_syn:
                self.tcp_connections[conn_key] = 'SYN_RECEIVED'
            elif state == 'SYN_RECEIVED' and flag_ack:
                self.tcp_connections[conn_key] = 'ESTABLISHED'
                if conn_key in self.connection_start_times:
                    self.connection_start_times.move_to_end(conn_key)
                    duration = current_time - self.connection_start_times[conn_key]
            elif state == 'ESTABLISHED' and flag_fin:
                self.tcp_connections[conn_key] = 'FIN_WAIT'
            elif flag_rst:
                del self.tcp_connections[conn_key]
                if conn_key in self.connection_start_times:
                    del self.connection_start_times[conn_key]
        elif reverse_key in self.tcp_connections:
            self.tcp_connections.move_to_end(reverse_key)
        else:
            if flag_syn and not flag_ack:
                self.tcp_connections[conn_key] = 'SYN_SENT'
                self.connection_start_times[conn_key] = current_time
                
                while len(self.tcp_connections) > MAX_CONNECTIONS:
                    oldest_key, _ = self.tcp_connections.popitem(last=False)
                    if oldest_key in self.connection_start_times:
                        del self.connection_start_times[oldest_key]
                    self.active_connections.discard(oldest_key)
                
                while len(self.connection_start_times) > MAX_CONNECTIONS:
                    self.connection_start_times.popitem(last=False)
        
        if conn_key in self.tcp_connections:
            self.active_connections.add(conn_key)
        else:
            self.active_connections.discard(conn_key)
    
    def process_packet(self, data):
        current_time = time.time()
        packet_size = len(data)
        
        dest_mac, src_mac, eth_proto, payload = self.parse_ethernet_frame(data)
        
        if eth_proto != ETH_P_IP:
            return
        
        version, header_length, ttl, proto, src_ip, target_ip, ip_payload = self.parse_ip_header(payload)
        
        if self.filter_ip and self.filter_ip != src_ip and self.filter_ip != target_ip:
            return
        
        with self.lock:
            self.packet_count += 1
            
            if proto == ICMP_PROTO:
                self.protocol_bytes['ICMP'] += packet_size
                icmp_type, code, checksum, icmp_data = self.parse_icmp_packet(ip_payload)
                
            elif proto == TCP_PROTO:
                self.protocol_bytes['TCP'] += packet_size
                src_port, dest_port, seq, ack, urg, ack_flag, psh, rst, syn, fin, tcp_data = self.parse_tcp_segment(ip_payload)
                
                self.ip_bytes[src_ip] += packet_size
                
                self.update_tcp_connection(src_ip, src_port, target_ip, dest_port, (syn, ack_flag, fin, rst), current_time)
                
                if syn and not ack_flag:
                    syn_flood, count = self.detect_syn_flood(src_ip, current_time)
                    if syn_flood:
                        print(f"\n[!] SYN Flood detected from {src_ip}: {count} SYN packets/second")
                
                port_scan, port_count = self.detect_port_scan(src_ip, dest_port, current_time)
                if port_scan:
                    print(f"\n[!] Port scan detected from {src_ip}: {port_count} different ports in 10 seconds")
                
            elif proto == UDP_PROTO:
                self.protocol_bytes['UDP'] += packet_size
                src_port, dest_port, size, udp_data = self.parse_udp_segment(ip_payload)
                self.ip_bytes[src_ip] += packet_size
    
    def print_stats(self):
        while self.running:
            time.sleep(1)
            current_time = time.time()
            elapsed = current_time - self.start_time
            
            with self.lock:
                print("\033c", end="")
                print("=" * 80)
                print(f"Network Traffic Monitor - Running for {elapsed:.1f} seconds | Packets: {self.packet_count}")
                print("=" * 80)
                
                print("\n[Traffic Rate (bytes/sec)]")
                for proto in ['TCP', 'UDP', 'ICMP']:
                    bytes_sec = self.protocol_bytes[proto] - self.protocol_bytes_prev[proto]
                    print(f"  {proto:5}: {bytes_sec:10} bytes/sec")
                    self.protocol_bytes_prev[proto] = self.protocol_bytes[proto]
                
                print("\n[Active Connections]")
                print(f"  Total active TCP connections: {len(self.active_connections)}")
                
                if self.tcp_connections:
                    print("\n  TCP Connection States:")
                    state_counts = defaultdict(int)
                    for state in self.tcp_connections.values():
                        state_counts[state] += 1
                    for state, count in state_counts.items():
                        print(f"    {state}: {count}")
                
                print("\n[Top 5 Source IPs by Traffic]")
                sorted_ips = sorted(self.ip_bytes.items(), key=lambda x: x[1], reverse=True)[:5]
                for i, (ip, bytes_total) in enumerate(sorted_ips, 1):
                    print(f"  {i}. {ip:15} - {bytes_total:10} bytes")
                
                print("\n" + "=" * 80)
                print("Press Ctrl+C to stop")
                print("=" * 80)
    
    def save_to_csv(self):
        if not self.output_file:
            return
        
        with open(self.output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Category', 'Item', 'Value'])
            
            writer.writerow(['Protocol Traffic', 'TCP', self.protocol_bytes['TCP']])
            writer.writerow(['Protocol Traffic', 'UDP', self.protocol_bytes['UDP']])
            writer.writerow(['Protocol Traffic', 'ICMP', self.protocol_bytes['ICMP']])
            
            writer.writerow(['Connections', 'Active Connections', len(self.active_connections)])
            
            writer.writerow(['Top IPs', '', ''])
            sorted_ips = sorted(self.ip_bytes.items(), key=lambda x: x[1], reverse=True)[:5]
            for i, (ip, bytes_total) in enumerate(sorted_ips, 1):
                writer.writerow(['Top IPs', f'Top{i} {ip}', bytes_total])
    
    def start(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            
            if self.interface:
                s.bind((self.interface, 0))
            
            print(f"Starting network monitor on interface: {self.interface or 'all'}")
            print(f"Filter: {self.filter_ip or 'none'}")
            print(f"Output file: {self.output_file or 'none'}")
            print("Press Ctrl+C to stop...\n")
            
            stats_thread = threading.Thread(target=self.print_stats, daemon=True)
            stats_thread.start()
            
            while self.running:
                try:
                    data, addr = s.recvfrom(65535)
                    self.process_packet(data)
                except socket.error as e:
                    print(f"Socket error: {e}")
                    continue
                
        except PermissionError:
            print("Error: This program requires root privileges. Please run with sudo.")
            sys.exit(1)
        except KeyboardInterrupt:
            print("\n\nStopping monitor...")
            self.running = False
            self.save_to_csv()
            print(f"Statistics saved to {self.output_file}")
            print("Monitor stopped.")
        except Exception as e:
            print(f"Error: {e}")
            sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description='Network Traffic Monitor')
    parser.add_argument('--interface', '-i', help='Network interface to monitor')
    parser.add_argument('--filter', help='Filter by IP address (e.g., ip=192.168.1.1)')
    parser.add_argument('--output', '-o', help='Output CSV file to save statistics')
    
    args = parser.parse_args()
    
    filter_ip = None
    if args.filter:
        if args.filter.startswith('ip='):
            filter_ip = args.filter[3:]
        else:
            filter_ip = args.filter
    
    monitor = NetworkMonitor(
        interface=args.interface,
        filter_ip=filter_ip,
        output_file=args.output
    )
    monitor.start()

if __name__ == '__main__':
    main()
