docker compose --profile ha down 2>/dev/null && echo "Docker containers stopped with HA profile"

docker stop $(docker ps -aq) 2>/dev/null && echo "All containers stopped"

docker rm $(docker ps -aq) 2>/dev/null && echo "All containers removed"

docker compose --profile ha up 2>/dev/null && echo "Docker containers restarted with HA profile"