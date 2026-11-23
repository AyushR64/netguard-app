import { Client } from '@stomp/stompjs';
import SockJS from 'sockjs-client';

export function createStompClient({ onAlert, onForecast, onConnectChange }) {
  const client = new Client({
    webSocketFactory: () => new SockJS('http://localhost:8080/ws'),
    reconnectDelay: 3000,
    onConnect: () => {
      if (onConnectChange) onConnectChange(true);

      if (onAlert) {
        client.subscribe('/topic/alerts', (msg) => {
          try {
            onAlert(JSON.parse(msg.body));
          } catch (err) {
            console.error('Failed to parse alert message', err);
          }
        });
      }

      if (onForecast) {
        client.subscribe('/topic/forecasts', (msg) => {
          try {
            onForecast(JSON.parse(msg.body));
          } catch (err) {
            console.error('Failed to parse forecast message', err);
          }
        });
      }
    },
    onDisconnect: () => {
      if (onConnectChange) onConnectChange(false);
    },
    onWebSocketClose: () => {
      if (onConnectChange) onConnectChange(false);
    },
  });

  client.activate();
  return client;
}