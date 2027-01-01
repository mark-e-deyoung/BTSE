import json,sys
for path in sys.argv[1:]:
 r=json.load(open(path)); print('\n====',r['name'],r['scenario'],'lt',r['libtorrent_version'])
 print('fixture',r['fixture'])
 print('probe flags',r.get('probe_torrent_flags_at_add'))
 print('events',r['events'])
 print('metadata',r.get('metadata_final'))
 for role,t in r['torrents_final'].items():
  print(role,'torrent',{k:t[k] for k in ('state','has_metadata','is_seeding','paused','upload_mode','announcing_to_dht','total_download','total_upload','total_payload_download','total_payload_upload','total_done','total_wanted','num_peers','flags','file_priorities') if k in t})
 for role,s in r['sessions_final'].items(): print(role,'session',s)
 print('probe dir',r['probe_save_dir_listing'],'capture',r['capture_stats'],'pkts',r['capture_packet_count'],'non-lo',r['non_loopback_packets'],'lo',r['lo_counters_start'],'->',r['lo_counters_end'])
 print('UDP counts:')
 for c in r['udp_dht']['counts']: print(' ',c)
 print('TCP flows:')
 for f in r['tcp_flows']:
  b=f['bt']; print(' ',f['sport'],'->',f['dport'],f['src_role'],'->',f['dst_role'],'pkts',f['packets'],'bytes',b.get('stream_bytes'),'msgs',b.get('message_counts'),'piece_bytes',b.get('piece_payload_bytes'),'requested',b.get('requested_payload_bytes'),'gaps',f['reassembly_gap_bytes'],'errors',b.get('errors'),'tail',b.get('unparsed_tail_bytes'))
  for e in b.get('extended_messages',[]): print('    ext',e)
 print('alerts interesting:')
 for a in r['alerts_interesting']: print(' ',a)
 print('alert counts',r['alert_counts'])
 for k in ('seeder_auto_announce_observed','probe_dht_peers_seen','connect_target','connect_target_source'):
  if k in r: print(k,r[k])
