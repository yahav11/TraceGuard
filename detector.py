import time
from urllib.parse import unquote

log_path="/var/log/apache2/access.log"
patterns=["../","..;","..\\"]

with open(log_path,"r") as log:
	log.seek(0,2)
	
	print("Monitoring started...")
	while True:
		line=log.readline()
		if not line:
			time.sleep(0.5)
			continue
		parts=line.split('"')
		if len(parts)<2:
			continue

		request=parts[1]
		request_parts=request.split()

		if len(request_parts)<2:
			continue
		path =request_parts[1]
		decoded=unquote(path)

		for pattern in patterns:
			if pattern in decoded:
				print("ALERT:Possible Path Traversal")
				print(line)
				break
		else:
			print("Normal request: ",line)


