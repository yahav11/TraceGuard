import time
from urllib.parse import unquote

test_mode = True

if test_mode:
    log_path = "test_access.log"
else:
    log_path = "/var/log/apache2/access.log"
patterns=["../","..;","..\\"]

with open(log_path,"r") as log:
	if test_mode:
		log.seek(0, 0)
	else:
		log.seek(0, 2)
	
	print("Monitoring started...")
	while True:
		line=log.readline()
		if not line:  #שקול  if line == "":
			if test_mode:
				break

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
				#כתיבה לקובץ התראות
				with open("alerts.log", "a") as alert_file:
					alert_file.write(line)
				break
		else:
			print("Normal request: ",line)


