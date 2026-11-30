set -eu
chmod 700 /tmp/cdn-mesh-amd64
rm -rf /tmp/cdn-mesh-shadow
mkdir -p /tmp/cdn-mesh-shadow/templates /tmp/cdn-mesh-shadow/data
printf 'proxies:\n- name: XHTTP\n  server: __PREFERRED_IP__\n  version: __VERSION__\n' > /tmp/cdn-mesh-shadow/templates/sj.yaml
printf 'upload-secret' > /tmp/cdn-mesh-shadow/upload.token
printf 'probe-secret' > /tmp/cdn-mesh-shadow/probe.token
printf 'admin-secret' > /tmp/cdn-mesh-shadow/admin.token
printf 'status-secret' > /tmp/cdn-mesh-shadow/status.token
cat > /tmp/cdn-mesh-shadow/config.json <<'EOF'
{
  "host":"127.0.0.1","port":21097,
  "data_dir":"/tmp/cdn-mesh-shadow/data",
  "templates_dir":"/tmp/cdn-mesh-shadow/templates",
  "upload_token_file":"/tmp/cdn-mesh-shadow/upload.token",
  "probe_token_file":"/tmp/cdn-mesh-shadow/probe.token",
  "admin_token_file":"/tmp/cdn-mesh-shadow/admin.token",
  "status_token_file":"/tmp/cdn-mesh-shadow/status.token",
  "subscription_tokens":{"mobile-home:sj":"sub-secret"},
  "vps_ids":["sj"],"allowed_networks":["mobile-home"],
  "policy":{"min_speed_mbps":1,"max_loss":0.2,"promote_after":2,"rollback_after":2,"cooldown_seconds":0,"hysteresis":0.1,"max_candidates":32,"candidate_ttl_seconds":129600}
}
EOF
/tmp/cdn-mesh-amd64 controller --config /tmp/cdn-mesh-shadow/config.json >/tmp/cdn-mesh-shadow/server.log 2>&1 &
pid=$!
cleanup() { kill "$pid" 2>/dev/null || true; rm -rf /tmp/cdn-mesh-shadow /tmp/cdn-mesh-amd64; }
trap cleanup EXIT
sleep 2
python3 - <<'PY'
import json,time,urllib.request,datetime
base='http://127.0.0.1:21097'
def post(path,body,token):
 data=json.dumps(body).encode(); req=urllib.request.Request(base+path,data=data,headers={'Content-Type':'application/json','Authorization':'Bearer '+token}); r=urllib.request.urlopen(req,timeout=5); return r.status,r.read()
seq=0
def m(ip,speed):
 global seq
 seq+=1
 return {'network_id':'mobile-home','vps_id':'sj','candidate_ip':ip,'loss':0,'latency_ms':100,'speed_mbps':speed,'colo':'HKG','observed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'validated':True,'request_id':f'shadow-{seq:04d}'}
for _ in range(2): post('/measurements',m('104.21.74.239',5),'upload-secret')
for _ in range(2): post('/measurements',m('172.66.196.31',8),'upload-secret')
r=urllib.request.urlopen(base+'/sub/mobile-home/sj/sub-secret',timeout=5); body=r.read(); assert b'172.66.196.31' in body; assert r.headers['X-Subscription-Version']=='2'
req=urllib.request.Request(base+'/status',headers={'Authorization':'Bearer status-secret'}); status=json.load(urllib.request.urlopen(req,timeout=5)); assert status['networks'][0]['active_ip']=='172.66.196.31'
post('/admin/rollback',{'network_id':'mobile-home','vps_id':'sj','version':1},'admin-secret')
body=urllib.request.urlopen(base+'/sub/mobile-home/sj/sub-secret',timeout=5).read(); assert b'104.21.74.239' in body
print('go_controller_shadow=ok')
PY
