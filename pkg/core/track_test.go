package core

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSenser(t *testing.T) {
	recv := make(chan *Packet) // blocking receiver

	sender := NewSender(nil, &Codec{})
	sender.Output = func(packet *Packet) {
		recv <- packet
	}
	require.Equal(t, "new", sender.State())

	sender.Start()
	require.Equal(t, "connected", sender.State())

	sender.Input(&Packet{})
	sender.Input(&Packet{})

	require.Equal(t, 2, sender.Packets)
	require.Equal(t, 0, sender.Drops)

	// important to read one before close
	// because goroutine in Start() can run with nil chan
	// it's OK in real life, but bad for test
	_, ok := <-recv
	require.True(t, ok)

	sender.Close()
	require.Equal(t, "closed", sender.State())

	sender.Input(&Packet{})

	require.Equal(t, 2, sender.Packets)
	require.Equal(t, 1, sender.Drops)

	// read 2nd
	_, ok = <-recv
	require.True(t, ok)

	// read 3rd
	select {
	case <-recv:
		ok = true
	default:
		ok = false
	}
	require.False(t, ok)
}

func TestReceiverGivesEachChildItsOwnPacket(t *testing.T) {
	recv := NewReceiver(nil, &Codec{Name: CodecH264, PayloadType: 98})

	payload := []byte{0x65, 0x11, 0x22, 0x33}
	var got [2]*Packet
	var wg sync.WaitGroup
	wg.Add(len(got))

	senders := make([]*Sender, len(got))
	for i := range got {
		sender := NewSender(nil, recv.Codec)
		senders[i] = sender
		sender.Handler = func(packet *Packet) {
			got[i] = packet
			wg.Done()
		}
		sender.HandleRTP(recv)
	}
	defer func() {
		for _, sender := range senders {
			sender.Close()
		}
	}()

	original := &Packet{
		Payload: append([]byte(nil), payload...),
	}
	original.Version = 2
	original.PayloadType = 98
	original.SequenceNumber = 7
	original.Timestamp = 90000
	recv.WriteRTP(original)

	wg.Wait()

	require.NotSame(t, got[0], got[1])
	require.Equal(t, payload, got[0].Payload)
	require.Equal(t, payload, got[1].Payload)
	require.Equal(t, uint16(7), got[0].SequenceNumber)
	require.Equal(t, uint16(7), got[1].SequenceNumber)

	got[0].Payload[0] = 0xFF
	got[0].SequenceNumber = 1
	require.Equal(t, payload, got[1].Payload)
	require.Equal(t, uint16(7), got[1].SequenceNumber)
	require.Equal(t, payload, original.Payload)
}
