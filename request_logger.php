<?php

$event= [
	'timestamp'=>date('c'),
	'ip'=> $_SERVER['REMOTE_ADDR'] ??'',
	'method'=> $_SERVER['REQUEST_METHOD']??'',
	'path'=> $_SERVER['SCRIPT_NAME']??''
	];
$allowed=['id','ip','name','page'];
$keys=array_flip($allowed);

$event['get'] = array_intersect_key($_GET,$keys);
$event['post'] = array_intersect_key($_POST, $keys);
foreach(['get','post'] as $type) {
	foreach($event[$type] as $key=> $value){
		if(!is_string($value)){
			unset($event[$type][$key]);
		}else{
			$event[$type][$key]= substr($value,0,2048);
		}
	}	
}

$json= json_encode($event, JSON_INVALID_UTF8_SUBSTITUTE);
if($json !==false) {
	file_put_contents(
		'/var/log/traceguard/requests.jsonl',
		$json . PHP_EOL,
		FILE_APPEND | LOCK_EX
	);
}

function traceguard_log_login($result){
	$event=[
		'timestamp' => date ('c'),
		'ip' => $_SERVER['REMOTE_ADDR'] ?? '',
		'method' => $_SERVER['REQUEST_METHOD'] ?? '',
		'path' => $_SERVER['SCRIPT_NAME'] ?? '',
		'login_result' => $result
	];

	$json = json_encode($event);

	if ($json !== false) {
		file_put_contents(
			'/var/log/traceguard/requests.jsonl',
			$json . PHP_EOL,
			FILE_APPEND | LOCK_EX
		);
	}
}
