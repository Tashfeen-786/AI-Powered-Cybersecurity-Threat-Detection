from pathlib import Path
import csv
ROOT=Path(__file__).resolve().parents[1]
path=ROOT/'data/synthetic/login_events.csv'
path.parent.mkdir(parents=True,exist_ok=True)
rows=[]
for i,(failed,freq,outcome) in enumerate([(0,1,'success'),(1,2,'success'),(0,1,'success'),(2,3,'success'),(7,18,'denied'),(11,27,'denied'),(1,4,'success'),(0,1,'success')],1):
 rows.append({'event_id':f'SIM-LOGIN-{i:03d}','user_id':f'demo-user-{(i%3)+1}','failed_login_count':failed,'login_frequency':freq,'source_category':'synthetic-private-range','outcome':outcome})
with path.open('w',newline='',encoding='utf-8') as f: w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
print(path)
