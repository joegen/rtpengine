#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpengine::AutoTest qw(:DEFAULT audio_sdp media_port hear types);
use Test::More;
use Time::HiRes;

# Voice after a refused and after an accepted fax. Without a jitter buffer, so that
# every packet can be counted.
autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1 -i 2001:db8:4321::1
			-n 2223 -c 12345 -f -L 7 -E -u 2222))
		or die;

my ($sock_a, $sock_b, $port_a, $port_b);

sub fax_sdp {
	my ($port, $version) = @_;
	return "v=0\r\no=- 1 $version IN IP4 198.51.100.14\r\ns=rollback\r\n"
		. "c=IN IP4 198.51.100.14\r\nt=0 0\r\nm=image $port udptl t38\r\n"
		. "a=T38FaxVersion:0\r\na=T38MaxBitRate:14400\r\n"
		. "a=T38FaxRateManagement:transferredTCF\r\na=T38FaxUdpEC:t38UDPRedundancy\r\n"
		. "a=sendrecv\r\n";
}

my $fax_port = 7000;
for my $transcoded (0, 1) {
	my $type_b = $transcoded ? 8 : 0;
	my @format_a = ('0 PCMU/8000');
	my @format_b = $transcoded ? ('8 PCMA/8000') : @format_a;
	my %codec = $transcoded ? (codec => { mask => ['PCMU'], transcode => ['PCMA'] }) : ();
	my $kind = $transcoded ? 'transcoded' : 'same format';
	my $seq = 1000;

	my $voice_call = sub {
		my ($name, $version) = @_;
		$port_b = media_port(rtpe_req('offer', "$name: voice offer", {
			'from-tag' => ft(), ($version > 1 ? ('to-tag' => tt()) : ()),
			flags => ['track-state'], ICE => 'remove', %codec,
			sdp => audio_sdp($fax_port, $version, @format_a),
		}));
		$port_a = media_port(rtpe_req('answer', "$name: voice answer", {
			'from-tag' => ft(), 'to-tag' => tt(), ICE => 'remove',
			sdp => audio_sdp($fax_port + 2, $version, @format_b),
		}));
	};
	my $voice = sub {
		my ($name) = @_;
		# what the fax gateway has sent before does not count
		hear($_, 0.02) for $sock_a, $sock_b;
		my (@to_a, @to_b);
		for (1 .. 20) {
			$seq++;
			snd($sock_a, $port_a, rtp(0, $seq, $seq * 160, 0x1111, "\x55" x 160));
			snd($sock_b, $port_b, rtp($type_b, $seq, $seq * 160, 0x2222, "\x66" x 160));
			Time::HiRes::sleep(0.02);
			push @to_a, hear($sock_a, 0);
			push @to_b, hear($sock_b, 0);
		}
		push @to_a, hear($sock_a, 0.15);
		push @to_b, hear($sock_b, 0.15);
		is_deeply(types(@to_a), { 0 => 20 }, "$name: 20 packets of type 0 to A");
		is_deeply(types(@to_b), { $type_b => 20 }, "$name: 20 packets of type $type_b to B");
	};

	for my $gateway (0, 1) {
		my $name = "fax asked by B and refused, $kind" . ($gateway ? ', gateway' : '');
		$fax_port += 10;
		($sock_a, $sock_b) = new_call(['198.51.100.14', $fax_port],
			['198.51.100.14', $fax_port + 2]);
		$voice_call->($name, 1);
		$voice->("$name, before");
		rtpe_req('offer', "$name: fax offer", {
			'from-tag' => tt(), 'to-tag' => ft(), flags => ['track-state'], ICE => 'remove',
			($gateway ? ('T.38' => ['decode']) : ()),
			sdp => fax_sdp($fax_port + 2, 2),
		});
		is(rtpe_req('rollback', "$name: rollback", {
			'from-tag' => tt(), 'to-tag' => ft(),
		})->{'rolled-back'}, 1, "$name: rolled back");
		$voice->("$name, after the rollback");
	}

	my $name = "fax accepted, then voice again, $kind";
	$fax_port += 10;
	($sock_a, $sock_b) = new_call(['198.51.100.14', $fax_port],
		['198.51.100.14', $fax_port + 2]);
	$voice_call->($name, 1);
	$voice->("$name, before");
	rtpe_req('offer', "$name: fax offer", {
		'from-tag' => ft(), 'to-tag' => tt(), flags => ['track-state'], ICE => 'remove',
		'T.38' => ['decode'], sdp => fax_sdp($fax_port, 2),
	});
	rtpe_req('answer', "$name: fax answer", {
		'from-tag' => ft(), 'to-tag' => tt(), ICE => 'remove',
		sdp => audio_sdp($fax_port + 2, 2, @format_b),
	});
	$voice_call->($name, 3);
	$voice->("$name, after the fax");
}

done_testing();
