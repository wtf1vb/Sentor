// Isolated IPC fixture for UI checks. This file is outside frontendDist.
(() => {
  const now = Date.now(), stamp = Math.floor(now/1000), today = new Date();
  const date = `${today.getFullYear()}-${String(today.getMonth()+1).padStart(2,'0')}-${String(today.getDate()).padStart(2,'0')}`;
  const conns = [
    {id:'edge-1',pid:10,name:'browser.exe',path:'C:\\Apps\\browser.exe',tcp:true,rip:'203.0.113.10',rport:443,lport:51000,state:'ESTABLISHED',din:1000000,dout:40000,tin:18000000,tout:1200000,age:45,domain:'one.test',domain_exact:true,route:'vpn'},
    {id:'edge-2',pid:10,name:'browser.exe',path:'C:\\Apps\\browser.exe',tcp:true,rip:'203.0.113.10',rport:443,lport:51001,state:'ESTABLISHED',din:10000,dout:400,tin:180000,tout:12000,age:45,domain:'one.test',domain_exact:true,route:'direct'},
    {id:'curl-1',pid:20,name:'curl.exe',path:'C:\\Apps\\curl.exe',tcp:true,rip:'198.51.100.20',rport:80,lport:52000,state:'ESTABLISHED',din:100,dout:40,tin:1000,tout:400,age:30,domain:'two.test',domain_exact:true,route:'direct'},
    {id:'game-1',pid:30,name:'game.exe',path:'C:\\Apps\\game.exe',tcp:false,rip:'192.0.2.30',rport:27032,lport:53000,state:'—',din:50000,dout:10000,tin:2000000,tout:500000,age:80,domain:null,domain_exact:false,route:'vpn'}
  ];
  const requests = [
    {id:1,app:'browser.exe',pid:10,path:'C:\\Apps\\browser.exe',method:'GET',url:'https://one.test/data',version:'HTTP/2',kind:'https',status:200,started_at:now-20000,duration_ms:200,request_bytes:40,response_bytes:2048,state:'complete',error:null,connection:{id:'https-first',local_ip:'192.168.1.2',local_port:51000,remote_ip:'203.0.113.10',remote_port:443}},
    {id:2,app:'browser.exe',pid:10,path:'C:\\Apps\\browser.exe',method:'POST',url:'https://one.test/error',version:'HTTP/2',kind:'https',status:503,started_at:now-19000,duration_ms:400,request_bytes:80,response_bytes:4096,state:'complete',error:null,connection:{id:'https-first',local_ip:'192.168.1.2',local_port:51000,remote_ip:'203.0.113.10',remote_port:443}},
    {id:3,app:'curl.exe',pid:20,path:'C:\\Apps\\curl.exe',method:'GET',url:'http://two.test/',version:'HTTP/1.1',kind:'http',status:200,started_at:now-10000,duration_ms:40,request_bytes:60,response_bytes:1000,state:'complete',error:null,connection:{id:'http-curl',local_ip:'192.168.1.2',local_port:52000,remote_ip:'198.51.100.20',remote_port:80}}
  ];
  for (const conn of conns) conn.started_at = stamp - conn.age;
  const rules = [
    {id:'speed',name:'Высокая скорость загрузки',type:'speed',app:'all',source:'all',threshold:3,duration:30,window:'day',severity:'warn',cooldown:300,enabled:true},
    {id:'new',name:'Новое приложение',type:'new',app:'all',source:'all',threshold:1,duration:1,window:'day',severity:'info',cooldown:300,enabled:true},
  ];
  const alerts = {rules,paused:false,running:true,error:null,events:[
    {id:'e1',rule:{...rules[0]},app:'browser.exe',pid:10,path:'',host:'one.test',source:'vpn',time:now-60000,read:false,snoozed_until:null,actual:8,duration:40,count:2,occurrences:[{time:now-70000,actual:7},{time:now-60000,actual:8}]},
    {id:'e2',rule:{...rules[1]},app:'curl.exe',pid:20,path:'',host:'two.test',source:'direct',time:now-180000,read:false,snoozed_until:null,actual:1,duration:1,count:1,occurrences:[{time:now-180000,actual:1}]}
  ]};
  const rows = [
    {date,hour:today.getHours(),app:'browser.exe',path:'',host:'one.test',route:'vpn',down:1200000000,up:200000000,legacy:false},
    {date,hour:today.getHours(),app:'browser.exe',path:'',host:'one.test',route:'direct',down:300000000,up:100000000,legacy:false},
    {date,hour:today.getHours(),app:'curl.exe',path:'',host:'two.test',route:'direct',down:500000000,up:50000000,legacy:false},
    {date,hour:null,app:'curl.exe',path:'',host:'',route:'unknown',down:200000000,up:20000000,legacy:true}
  ];
  const http = {requests,running:true,limit:500,evicted:0,capture_interfaces:2,https:{enabled:false,phase:'off',autostart:false,certificate_installed:false}};
  const clone = x => structuredClone(x), calls = [];
  const api = {
    TrafficSysState:async()=>clone({running:true,down:1200000,up:60000,sess_down:40000000,sess_up:3000000,conns,procs:[],adapters:[]}),
    TrafficState:async()=>({available:true,conns:[],apps:[],down_rate:10,up_rate:1}),
    TrafficIcons:async()=>({}),
    HttpDebugState:async()=>clone(http),
    HttpDebugDetail:async id=>({request:clone(requests.find(r=>r.id===id)),request_headers:[{name:'accept',value:'application/json'},{name:'authorization',value:'[скрыто]'}],response_headers:[{name:'content-type',value:'application/json'}]}),
    HttpDebugStart:async()=>{http.running=true;return clone(http)},HttpDebugStop:async()=>{http.running=false;return clone(http)},
    HttpDebugClear:async()=>{http.requests.length=0;return clone(http)},
    HttpDebugFirewall:async allow=>'Тестовая настройка брандмауэра '+allow,
    HttpDebugHttps:async action=>{calls.push({action});return clone(http)},
    TrafficReport:async()=>clone({rows,started_at:stamp-86400,today:date,running:true,error:null}),
    TrafficMonitorChart:async range=>Array.from({length:60},(_,i)=>{
      const step = range==='1h'?60:range==='15m'?15:5,down=i===38?18:4+Math.sin(i/5)*2,up=down/8;
      return {ts:stamp-(59-i)*step,down:down+1,up:up+.2,apps:{'browser.exe':[down,up],'curl.exe':[.4,.1]},hosts:[{app:'browser.exe',host:'one.test',route:'vpn',pid:10,down,up},{app:'curl.exe',host:'two.test',route:'direct',pid:20,down:.4,up:.1}]};
    }),
    TrafficAlerts:async()=>clone(alerts),
    TrafficSaveRule:async rule=>{calls.push({method:'save',rule:clone(rule)});const i=alerts.rules.findIndex(r=>r.id===rule.id); if(i>=0)alerts.rules[i]=clone(rule);else alerts.rules.push({...rule,id:'r'+alerts.rules.length});return clone(alerts)},
    TrafficAlertAction:async(action,ids,value)=>{
      calls.push({action,ids,value});
      if(action==='pause')alerts.paused=value;
      if(action==='delete_rule')alerts.rules=alerts.rules.filter(r=>!ids.includes(r.id));
      for(const event of alerts.events.filter(e=>ids.includes(e.id))){if(action==='read')event.read=value;if(action==='snooze'){event.snoozed_until=value?Date.now()+3600000:null;if(value)event.read=true}}
      return clone(alerts);
    },
    TrafficCheckRule:async id=>{calls.push({method:'check',id});return 'Сейчас 8 Мбит/с; порог 3 Мбит/с. Выше порога 40 из 30 с.'},
  };
  window.go={main:{App:api}}; window.fixture={conns,requests,alerts,rows,calls,api};
})();
