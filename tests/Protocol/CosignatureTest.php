<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Crypto\Tests\Protocol;

use Exception;
use FediE2EE\PKD\Crypto\Enums\SigningAlgorithm;
use FediE2EE\PKD\Crypto\Exceptions\CryptoException;
use FediE2EE\PKD\Crypto\Exceptions\JsonException;
use FediE2EE\PKD\Crypto\Exceptions\NotImplementedException;
use FediE2EE\PKD\Crypto\Merkle\IncrementalTree;
use FediE2EE\PKD\Crypto\Protocol\{
    Cosignature,
    HistoricalRecord
};
use FediE2EE\PKD\Crypto\SecretKey;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\Exception\PQCryptoCompatException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use SodiumException;
use Throwable;

class CosignatureTest extends TestCase
{
    private const array EMPTY_HEAD = [
        '!pkd-context' => Cosignature::CONTEXT,
        'current-time' => '1700000000',
        'log-url' => 'https://log.example.org',
        'tree-size' => '0',
        'merkle-root' => 'pkd-mr-v1:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU',
    ];

    /**
     * @throws CryptoException
     * @throws SodiumException
     * @throws Exception
     */
    private static function fixtureRecord(): HistoricalRecord
    {
        // PKD specification vector "basic-enrollment-and-fireproof", first AddKey.
        $record = [
            '!pkd-context' => 'https://github.com/fedi-e2ee/public-key-directory/v1',
            'action' => 'AddKey',
            'message' => [
                'actor' =>
                    'AQ1zd0IOJxTtCmEc1bTGLCoFYGVboYjKho7ymzjdAaX0uo76lz2MSXznh55c6mv5e6olWUW4a51qClz2eHO5RF_YsA1sGQ6W'
                    . 'tU42KDQmZr69ggmSyTc5w4gvLZ1rMbCfgeuiru7nW8SPR9vdRWveSTMwVWmeow0KD3ynQA7FVHQ',
                'public-key' =>
                    'AfxfEQHjaPDts7-LB07EijOh5_PF_VEpyZs4fnFzCDL_cJLyU9tP1RPMdFSzHWxCHwWwVKpzCwXAwDXsyIx7er3nPQmPK1-Y'
                    . '4cE48Yw_MlWWnRjFrtyoYGn2S336S9BJ5UK6Yr-cLPv7qBkD3DOmBxfgxLSxwYwm7E20gTAYN-8BqhXROUIUNtbu38UbHfyV'
                    . '11DSCR7eWQ2JcKW0Y1mXcYlXsb0e6npe1Chc5F6NBaY_QDbIrXTinQb3jOwLDXSfFqbCsVjZmm7OPQRXLSqpgevWyjG6SqTd'
                    . 'RlooDrDS2X2h-mmW81Mcgz62IdEiyppt0d-Q1gOmGPGvvjn0VqcuAG3ATUjm1flqK8linPpjQ1m4m3NuPwcqLKjbGWth9r8w'
                    . 'L1fJXZPZnVCNWOa3G879hxCs9UrLArpjGloWeQgo99sKhI1gbV-4pgr9AqvVJSCUnk4EWkLhYykjXpQ2RIJlMnRxoJrre40Y'
                    . 'XvDXu5sa_f_1jlHyzsStOhcIkprJ3rWgwyZU2CB4YBYiiurAEoQ3adxBQmeG2LzrPjpwOh2rIYfY2vwCSfXYZ_FrTavDrux5'
                    . 'mD6-0BU-zxvo90c5Vo93Rzd1njvE7dTr2XYqQlhQslla2_CKokgZZKe1M-nhD6WkwNnUiVEFjJCbt1CJfC0gVtwLsjF-O5C-'
                    . '9pOs1E4K2fNwUVtbLprYwtxQouf6FwFHRjCbi234j1iiaF4DtiuEGKyEJJfKP94SZuGZ4SinUmfdtj0wfp9LdSfwfKjdd_F5'
                    . '6kblVin69ZGqnEUYSUwoh_COJ_lwm1dAq-NKqIF9mvuMSpxhFsnwkWYRFsL77IdlHEeWIBzcYICp3AsQMw-BG53rBDLJiD74'
                    . '1rlr_Ad0rasZGdiB8TKOBUfbW1KMsiHWmJlOVWe3_QoW8ZDzhhnViCCWcEDHXunNqavLovI-uuHTpjZ_oN4vMAQkR21Sw37i'
                    . 'rdydPltZPYz8xHSkh3E0hMnVKxOxiIwC6wQP7Y6eBARSg4VqUXTufm8JU2jbRurtrS8j0sAsVHFcdeknj0xjMN8m9kqwSNeG'
                    . 'rfVHnsYHWRBoM1q1q3zdHs-yaHf1O7v3uVICEpssw0ApSHiZ1j2VTbuq99mY_8l9oOm7S3qSfYcwR7FZRkeyYWhLsvE4CRLp'
                    . 'WSx2LaAYuvGFizk3tqwArfvrPQ6PZOG2kJ4eicwHYiMwkqxhE_ZzWytJVG8M_Yyy_i6sGPzaOZ60CHXb4jWkcfll-SdVBqoW'
                    . 'OjuEW5Hz2rB8Gqggg2rwCWJEkayghLJsUSd760NOo5iIVklzmk_cTUTJEibciVarbdvtFQb5dnGGsqhu5Hh6CyKipRRaEZt_'
                    . '2JpFcI2H1udi33_eH6bq-g-9F_SFnT7hKbj7ROq8qwxTA9OI7nHjaNwRFGNI2cSt31SoZTP6NCOCDsQOHXGqpRhzi6vE6Q77'
                    . 'MGzQ9pz3j28tCUKSsc9XgSsdcVrzAEm8HliHravYFEhKTYI1ZR55gmlnIoRs4ZxY-UwQeINzUcSqp2m3uAyiH4gHdWS7w-sU'
                    . 'eeJLfOzqH2NqpiQl-t9NAuEZgJ9ftpWWDwQlGVzcFv-Y3OwecHvwd-7pKkoISko7m72-_SO-A7FZIPr5o9ipLcQlAz9j1w5a'
                    . 'CxOr2aEbibVOLFOM39l-IXkYlgdyg0DmIMBStY0msuosaBYplxmJ4MLUI9nYHhE6aosP_UBQrjWv88FuB2weX9pS5EmvGGYV'
                    . 'h0C-lLi25hghwJqZA5RXlY4B1sYK0mbPJLgDmw7js2TFslKWmMg3pRTjMc_OKIt8Zy88TFOWoVe6s1y1jHqM5Kgz2CgKjSW5'
                    . '1e0jD_REzeXs8C8-oOU7nL90eKMSYXHXcJjBa2EGkYzMFawsHCwY9DCajUgmtXNLU9rtdLXx6kJbfD0W9xYALcTWPnbMa9mU'
                    . 'E2Pocr1Jgugn9yfAjMLlX7yRLDIJupahegwphUzLup5azj5E3n8JOVc81eTTedtZ_Nf1scvitJEWzamt4MbDVPH2g9bmZB9J'
                    . 'yX5bPtKGtjcJOGNR6QVXggch5-WGCPrJ6r_6CWJwp-VtCsIqthbPc2dn7xDqiuS8ojOCPWmbQAcaf_X175X6fns8LCUXnsow'
                    . 'zNOEy2aH44kp8-Nd_9RDWW8CoQcqU1GMNo6BPG_4OhgYKpW02NFMT5L9soaJ-5XdWAkvmKGOAmtyNp0VtIpsIvL5IFVG8O7o'
                    . 'ZMbTXVMsPGj6PqCyJonjQUwg4CvD3q2_QY5B8438Yy-xhel1k1iYanPy48gD-JK4ymInIuc1XAgZNPpgStHo16SOLp_FG8bb'
                    . '7DrfrRVodJtDoZafQgvNls3AK49Cv3ifpxnDxwJKupngpwYcF4kDT5BDIJzbFts2bKuumOir0ptB6NIMDTx5OmlphcVjL2mY'
                    . 'garCGRgR_KAVdA1xUL7VRU5sib_8WfmkZne-8mQ9uTyjVOaEiBg1OrCb_e_ra6MY1GeZvPLc-A',
                'time' => '1776655443',
            ],
            'recent-merkle-root' => 'pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            'signature' =>
                'fN86PMpxoNIc-J1d_NGOwQM0RRV8afEEVEUO5X_sTz1Bgd2mK1TMS2PwDtRzjo3YubGFrfgZaXj7PqAaVUC8-ZCQDT6ac_yT'
                . 'u2DxwYzdPby4hVysq2Z8lUU53L99wzmxOijto2JkwJbunktnAk6lhrSqd8QI77ud4dn7URbjhPEBQoj2V12yKqJ7_gvDBgo0'
                . 'Vb7zqDzEt6Ewi7tb9G3JhqZXuvxllOkIec-0Amcrnq2DZcgfgYwy16I-vtdzTQyowWBvq1BrrEgglm0U0RtK6SWNX8zrQxUW'
                . 'BJ8kmAW_1tEOEXaXMU5FNZgOKqoNQ1osGZcVTgMu8IsW4b5SNC1zaT3YjTUwgThyCAggPWnZYAZILNQG3QdNu5-izM6x7lUi'
                . 'G5jytFxThTMxWn6a7NmZPvnZ_AxXYJGZ2bSxv3UzLTDko_hARqypRksEEuMwFJpm2YhMAWvmqmrjeDmKCKNgVJewsoMjSv-e'
                . 'RpdbOWPLlJvOu_RLbHnroilb7YYOAzkK6M5PaywEqnsGLNxfXuWk-BrEZMcbz2kUGHG1XwkOIJ4aHXUYkUG6z9btJGWux8Y5'
                . 'y-fr-BOUipuG4aI6RhEuqWVhw8qdvWiWs8STpDKx2AmBF353k5H2oOn0F3g8l4Aku1CWMpYQjhJGjllWay7P0gkQwwBmwNe0'
                . 'gYj8APCU5vZ75yzZVi1yBw2k9f7ETtkW4pK90DLpIuRMlpQfkwMI1VMa7lr9g6B_VAumxfxjVU8F7U9_lz_xw54ys0FciFJ5'
                . 'ZxaZzlwqdar_ZGdyR3b0PwpBbxVd6o9NQ1AGO7Lpoo2Qq26geZxeaC_t14STbMSXMDu-HSUR7z3dFu3LkNF1mfNmJkON954E'
                . 'LIWf6dl6JI_dUbwg0jbdVf4c6OzzSiFHmuuir0-LHxLWtCEyLosvrxLqx8L3e5S695TXcMi5I1KnL0eUtm7jZnZuxHRa0wX1'
                . '9Au_ZwRbwLPGb2wqg7Pdk29GN_grLAUbndb4w1__oOYVW4g-8nit3UDHZXDj9oK__3XMybWFmIJk512e-WOQ01svGQHgzLYG'
                . 'nYizepR6UR42XRQ2qfJ72kRcuwLSI0Z7S9iE9PqQPMCOrXj78meKX4aY_g9YN5D88sz74Bo7WE78rli76v-dp-fJoqgVcHOR'
                . 'hzOkFu-jS3CbN1dYkFBUvVcjGq1TuuJr-NwcIr6AnLqqh94ouJucSEcqBmptB8Vjv0smliMqMuiPfxZyGhkjKFghRRqjNiOV'
                . 'tKdKkwbiWb1_y2u-vuKmu2QcHSSlTHorrYvzGwS9sEZ3V5syYcLSXEdhArBKwuWgHEwvdUMw75SP0Ll2g_WOzIjyMdepRQp3'
                . 'kmKrNTsxj0lvpNowYUDJN7y7lSZRicOv2ZpfLgwMfTk-uNwEduuGS6zfPppI-6IqkMlWuzFtjoVbtDsv8rvDdxtgcdxRsMvQ'
                . 'gzenZZpjiNsuGDUNnj9I3wkvlpv7ZNWCyFWsv2WC1z0-bsJPk6avOJxVWDDLwFbAkiATTK0RW1P6crsmYTg4dq-9ZBRZ8CSr'
                . 'A8JQWkQNlkkkrJD7Abr5C-dSAGP1PvIrYHnwlbcztvyu5ikmwhjsanm8_RT3YUyl-Dp1eUX0w8la8r-RIjgHt_Qxfz0u_Pn9'
                . '49zIIfyCTrjCx6g_-MnuI-NnsKl-DA70UnmDCEGgbCiMQLnO0zAKXK42AduR_tB5cGAVyccF2AIzhsL_q4uNNtxTVQjVEPAI'
                . 'psorqEps4-d8KBUgcMsUifzzRuDFjI_98IIVcr0SihgTxXU6_sIUk8tVEEE13jmsV1tpwJMJiHPui30RFS3suJwas9iZWkqr'
                . 'kO4MkMriIasugNsFXSxMvMlJH_Wsn6nf2f1_I-49jSYkPXa-XuSZcuG4FtjlFecBH1Jy6iV082bPX4x-3ZqmD-bFNQ_mqcxj'
                . 'OX7XcRjExyS9_RLPSLvHYGvKT1-SvYjPSlDPBAcjHGImQRqj0uyKBQms4BE_9BVZeF99zNSJtJwhaRzDKgZ_MmXiTwwiIU2L'
                . '9w_VohA-xqX3MD6epr91dzuCZWV7o1mXPQdnK7OLy5lQRkD6lk5-sQS6wfCOS0iArPVtOezOgktXKakVKR3JSyenhnLPnKzU'
                . 'pt0Jo5D4zcthdpVjy0blkOWehmZDg08eMMuRvELK7H940cSCFdJpjbOc-IH13aGdP_uCznrnYuY34W5_5nGvlON6bzTr8YIo'
                . 'IoZTBWkD7E8DZOgA1hEgEsfHAggYcLiODMo2ssGYLulpjp1eT8CyyBQxrZhJaFSD3cT2na-4XveEM_oeXoQGOjLxAXFIPvA5'
                . 'V1JcutGT6HD1NkSUMV8P_Xi9_bU1FYsGkWQCzjfY9yU-mw6HGw3hnVQfxiUt2DL1_8eXjIHfKXedMykwZKsZ8LQqSZgX06gi'
                . 'BZp4GqfBpmj140UZld_4a0-hqo05tHDK3S1KWDtVeTUr1VAm9jobMBjQZO--GJvrDfN-WBsq-CP6GvwNHv2az_xL99meDapn'
                . 'APMsO6nq4zZbqb-ZzhDpvRJomI_MFjroFNsuaOKbghNPAy8TfKlzXoTy2MK3sdO1KH7ROK8N2vgNKG8V3kRFBwkPBZinPCIE'
                . 'b-InlZ0wwLBC5Vi3rSroOp_9Uc5_FWxst1XK8wa2OLHVsqDVVukC5Vf2S3Eoe0A99Pb-g22ExwXxF-2vZRZZe0Ej-WyzXZGn'
                . 'PH_nHnPBgH7IOzNtOzkkArMp-JhyQ1knJFx-UeXiQ-O4TA3IJzlVsT6FhIE49mAk6IF7wPmnFTCE99xZIXubEG7hzWRq3kwc'
                . 'Ag6CZ3wnVyJiWpH_1YC7QpkVTErq3OG8-_CEEeOO2UN_tdxr_ykj7F9mgHC7IlrjnP45JMMuyDoepUwKRf2Ltrmq6XGvSruy'
                . 'x99vXhAtme9CUXySwHxMdTCS37huuPgPijOFff8mZ9Dmy1e50TUp9-6hxFsy9My6MpZAzOz4bduwHtjvmecSwmj_9eIn1WhE'
                . '4qFaPaQdjCg-PK8gd9Q0QKSLadIn0POo9KoIi6ne3WN90FKgWQW8tkel58RGNoOcFxUAkRq6V_FqPzXxbSbRKaQDkfq9atWL'
                . 'l0HmMqPOAbPXEAe9Yzo9uDxrtQgsvaJJqM4IoosDIZsICg4aOT9yg5ioqbTc-gUQO1RpbXN0f4CBrsjX9_wBAgcROD1DREVM'
                . 'U1hvdK2vs7fi-gESFVpidXyco6Spq6-ztLXA2eD5AAAAAAAAAAAAAA4eMkY',
        ];
        return HistoricalRecord::fromArray([
            'encrypted-message' => json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'dir-publickeyhash' => '-RoCcoX_WFbQEEbPixO7lFaW-y7fs0E3bWyyL3g8eks',
            'dir-signature' =>
                '8iLIS1sfbApNHnyLQOfyC0WGv_xxZEFoqn2I6ODWr3oDBftRyctib3u-dBMnfkl-U5s4dKR4AHb8czUWNA5xG_x-AHjnTV_o'
                . 'KP5cbKzcPgwFRA1LNhIF6jIy5Yc28-83d0XVh_UnvqBvXlKzpKVL_FHj7_xHnzR_mq44uKZfZtO4tKx4q9oDVtSOFaCOGShi'
                . 'D-j2IG9EZW1Le8TZwJabL5M6qAR38AD0R3HVXhCVwIzUUogfAb3UZvjtLTUxYL6k_pYeHMXKJYc47DIiBTrZXMcdwtHsFd2f'
                . '2G3NnBeP14LsAd0c-b-wMr9K4145RmZmRHUOjusvoBBtwOZFSIUrGbMoKloG2kTlqcgfly0m1Lur7CmDIVppoFGCuoRsm-Xj'
                . '9gGEic8wwus7072uRONWC9xP82OJ_JUMz9nU_5hXDlvM5UMYjyB4N7v8sttBYn3rU2-xWks96WGnLbct4Uk0gR4J8G5yOO58'
                . 'AWzwx-TBtCnWG_W16XknaauUp0huEwEzEx3DQh0kP_yOMZhVuXq9Yro9QllupTBzz3Yp45Rq6gRKCcHacM6rQnav3n5iCK3d'
                . 'HwvripPWg-QHIC6725SUJPNS8Ow4NVkbjQOyDuVIZHk0T1PqwlmUdWkypeFQcK_xXi3ZS8VFD8TXpIZj3wmB2mTJyLh57k5K'
                . 'BJh0bF9aGnlfVUpMPvUgy9r3PvzFb51cR2ExmW4ImEyUpzn-vAIx0nRiRpFgJZroiLY9CiqwSH6C8ru7FdC8XHpQQHo1sHhJ'
                . 'M5L71l4lHMjbKC-NY_QYFTLL56gxgYuKwb2GvLf-p1brCPizDT7esfjvPh56QtrWL-GEGyKsJtPnAJ91dumoA2wEHXuLnaS7'
                . '3O0KhdYTTTpUQzAXz613F_ZSwc-NcZvb_od1ztlnobRmxo5XXESe4uJLCAKzRAtNkIrPCPN8gEZCZP3nm9WisnNGHG6RBeqJ'
                . 'WgKTKRwn-qHiHh1y9lR0xbzkkiCREZZCeLcx7KcH8wM5JTFF0WJMlyPlPxxHTm6F3TKNZLCtomhaf58H2UtwrK-qyt4UEnl7'
                . 'JZIoZzrEA3HaKsNKpsGYsGJNeNpFxTlRu6PzefTZg_kKvJOOOweMxKOMQAovdnKWp8pU6vCGJAIivLjXb5kMimXbE8sSmHCg'
                . '8aY30fsh50fxME872IlrjXtAwr2UkHK3LTk4XXUoB88XNTT7iwZ2zAXiV_-_jjvki7kS5BgcjO_cEBOEgU9Dzfb1Yg8FyB_R'
                . 'mySOgfJuCHrj3vK4ojEslDJOPNCWQu1J6U8eMHajAyO2APtNr8kkTHihOkrJT0r6Ge30BMHiaX703yU5zaZ9PRRYbTZ28-Yy'
                . 'nafx_T5c9TNb6KLzjs52Kj3dZTpoMDEzWWMfyW61--8HBLwxCEGILluNGBwD2x9L8edfF4jU6ISMewxNC64Qqw719E-W160v'
                . 'zF4j8Z6FKTxSzsQe6O0mTRpkM79gI7FCgXOKDYjCbiEz_qwgnfDyIBY3GV5Lv5E__kiwbAtTOFfWy_cx3e8zzbGvEXTGAW7J'
                . 'xw5vhDSBKR8F0Js-9F7ShEArGofLwgybOwSAre4ADa2CBHzYtx8d7yW-f_X-kAWMQ-EBwL7ElzIydZ1vYryYKBMBESga_kSU'
                . '2Ng4Nc37ACuDYtRCI3wyU4ZXjXs2atYDL58zLKGznY6fjGhkeeltfCRZHCVzSSqyaUhPW_yjnpz7YvNYTmdkkSILLnt5KuPV'
                . 'geTMSmFu3npNtqgVwfUVMUvB0M7UGrXHU5erBCjQuFZN5Vea98OqS8ZQsIEYcaBg4-KIG3sTu4TcBb9UY0TqB0UAlBbvMqQu'
                . 'V8TQyuzlo7MGy6EDkemx25XiHJchnJSi702uUB2P0KLNH2EhL5C77YjcOSBLfVMC_WaEkj3C4_AhBlRDq1GrVk4wgcp29TPf'
                . 'E7z4CzV14cpQXEK1IThRhMVI8xmX_tqHYzt2o5qkWRCi2Uo9Tfd-1Kxa58FgkueJZ5mabxhmLl4G5t8270X5lg4-eo2v7Yeu'
                . 'kyoZ9KItnhmVuET_Ql3uwSgxM47JSZjuZlHOUxARPh6m18wNCuAkVVjn_jxtb1sa292Kp67T-OtZGMzILheLZz4nYvhZSLb-'
                . '-9WZ_5RtXv6Xwhm0PqAgZx1DO5Nv9C3bNZakZ3Gf_lX7Ei4T2ABJ6dXQ4FyndbnJMYoNXGdpJpWKtjEZagUpGi0rm9cwfYfm'
                . 'CcITQ7jZOeLCRYz_MQbXFHj86yi0rLxLawv9Pnn2VSLXvGq4WtbOKhBvoBYz5UbGqQVW4_EzAtseod63reOQp7DL_PxZVqkg'
                . 'M54RKmoIvx2n0DQJF42mK5j3Wc5uKX2smIn2ErJfWN2jXDK7rZAlix0YF3RXSkRAO38GeybILCL9IhwHnzoS2a9AUNPYLO9Q'
                . 'QRM_5OpX4OHO2Wt3VKYegMlGs1KBR98f6dfMXtytG2Cb7X-ikfgZvnEaLP2d4DPBZg7eEexjAfmVPzBuNCHWIOVU4D8UKSvK'
                . 'yre9FXXJQTnIL6tWmaCPtqgS1Op5sNb73xDyxRzQYZc8M8U33SNywzXOGtTm1AHSPtl5ISuQjYpeBmsrt_EOWGyKJJvmNcFP'
                . 'Trkzwbo52jdZoRleBfqLYcJeDBb3e9xv8BTiakKrRPXb6tbQ4DqBw85-t7e5MDyjjVNcGtj8evlCk01qqvJ1iGm5b0FMd3kR'
                . 'QKDIO7pU4sGqm2ZGALCka77w2uXUGzA3RupcksooBLiQjKvvukfMQuw2XBKbh9fLtgg0RokaAqHVre5sQLeIBhqw-jvauMuk'
                . 'MuZ-AoalLyGWq8XXd8TwiHaiMKr7sDQBGalGXdbVL2KmBOAnEWnp3MqzB_YKu7AX0QqNQR8GkROBEbcT0fX-4BglQYfG6HQy'
                . '5VV0a69hnAtY7v9tUwuvhcag-UYEpjQZQiShbrHPIv4xopfT6jvKo82rh2oy9VM1403hPrQbO6PoNC2ecQ-Ty99mWlwFJnyJ'
                . 'Oxia3PoObFB0p5ogY6G1YnaBqiXs9OSM07tff2qEz4JLoUB8Osmte8MQN9V7ORpWUAOWXqJFP0dOUsfL_sztOWLrRM0atZT_'
                . 'RVS7YmI43dyT9o93ukDohgqSL9fvL6RnUulxbXMLryEOGyEnKCxdYmVocXt8hIaQz-zxBi9Hen-IkJWfrbS7Jy9gfICEk7_J'
                . '0NHS3eLp7fP1Ji8xS1BvfH6AnrG-wc3y9AAAAAAAAAAAAAAAAAAAABMfMUE',
        ]);
    }

    /**
     * @throws CryptoException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public function testCosign(): void
    {
        $sk = SecretKey::generate();
        $tree = new IncrementalTree();
        $cosignature = new Cosignature($tree);

        $expected = 'pkd-mr-v1:_xKNHWu5SapqmsyzgBz00hNVe8vNLXvdgP09myv8O7M';
        $record = self::fixtureRecord();
        $beforeAppend = $cosignature->getTree()->toJson();
        $cosignature->append($record, $expected);
        $afterAppend = $cosignature->getTree()->toJson();
        $this->assertSame($expected, $cosignature->getTree()->getEncodedRoot());
        $this->assertNotSame($beforeAppend, $afterAppend);

        $cosigned = $cosignature->cosign($sk, 'https://localhost');
        $this->assertIsString($cosigned);
        $results = Cosignature::verifyCosignature($sk->getPublicKey(), $cosigned);
        $this->assertIsArray($results);
        $this->assertArrayHasKey('!pkd-context', $results);
        $this->assertArrayHasKey('current-time', $results);
        $this->assertArrayHasKey('log-url', $results);
        $this->assertArrayHasKey('merkle-root', $results);
        $this->assertArrayHasKey('signature', $results);

        $pk = $sk->getPublicKey();
        $this->assertTrue(Cosignature::verifyHead($pk, $cosigned, 'https://localhost', '1', $expected));
        $this->assertFalse(Cosignature::verifyHead($pk, $cosigned, 'https://other.test', '1', $expected));
        $this->assertFalse(Cosignature::verifyHead($pk, $cosigned, 'https://localhost', '2', $expected));
        $this->assertFalse(Cosignature::verifyHead($pk, $cosigned, 'https://localhost', '1', self::EMPTY_HEAD['merkle-root']));
    }

    /**
     * @throws CryptoException
     * @throws SodiumException
     */
    public function testAppendClonesState(): void
    {
        $tree = new IncrementalTree();
        $cosignature = new Cosignature($tree);
        $record1 = self::fixtureRecord();
        $stateBefore = $cosignature->getTree()->toJson();
        $tempTree = new IncrementalTree();
        $tempTree->addLeaf($record1->serializeForMerkle());
        $expectedRoot = $tempTree->getEncodedRoot();
        $cosignature->append($record1, $expectedRoot);
        $stateAfter = $cosignature->getTree()->toJson();
        $this->assertNotSame($stateBefore, $stateAfter, 'Original state mutated after append');
        $this->assertSame($expectedRoot, $cosignature->getTree()->getEncodedRoot(), 'Consistency check');
    }

    /**
     * @throws CryptoException
     * @throws SodiumException
     */
    public function testAppendWithWrongRootDoesNotModifyState(): void
    {
        $tree = new IncrementalTree();
        $cosignature = new Cosignature($tree);

        $record = self::fixtureRecord();

        $stateBefore = $cosignature->getTree()->toJson();

        try {
            // Use a wrong expected root (valid base64url but wrong hash)
            $cosignature->append($record, 'pkd-mr-v1:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX');
            $this->fail('Expected CryptoException was not thrown');
        } catch (CryptoException $e) {
            $this->assertStringContainsString('Merkle Root mismatch', $e->getMessage());
        }

        // Verify state was not modified (because clone is used and verification failed)
        $stateAfter = $cosignature->getTree()->toJson();
        $this->assertSame($stateBefore, $stateAfter);
    }

    /**
     * @throws CryptoException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public function testCosignRejectsDisallowedAlgorithm(): void
    {
        $sk = SecretKey::generate(SigningAlgorithm::ED25519);
        $cosignature = new Cosignature(new IncrementalTree());

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('ed25519 is not permitted');
        $cosignature->cosign($sk, 'example.com');
    }

    /**
     * @throws Throwable
     */
    public function testVerifyCosignatureRejectsDisallowedAlgorithm(): void
    {
        $edPk = SecretKey::generate(SigningAlgorithm::ED25519)->getPublicKey();

        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('ed25519 is not permitted');
        Cosignature::verifyCosignature($edPk, '{}');
    }

    /**
     * @throws Throwable
     */
    public function testSignatureInputUsesProtocolFieldOrder(): void
    {
        $expected = Cosignature::preAuthEncode([
            '!pkd-context', Cosignature::CONTEXT,
            'current-time', '1700000000',
            'log-url', 'https://log.example.org',
            'tree-size', '0',
            'merkle-root', self::EMPTY_HEAD['merkle-root']
        ]);
        $this->assertSame(
            $expected,
            Cosignature::signatureInput(array_reverse(self::EMPTY_HEAD))
        );
    }

    public static function invalidHeads(): array
    {
        return [
            'missing context' => [
                '!pkd-context',
                null,
                'Missing or invalid cosignature field !pkd-context'
            ],
            'timestamp with leading zero' => [
                'current-time',
                '01',
                'Invalid cosignature timestamp'
            ],
            'HTTP URL' => [
                'log-url',
                'http://log.example.org',
                'Expected an HTTPS log URL'
            ],
            'invalid HTTPS URL' => [
                'log-url',
                'https://',
                'Expected an HTTPS log URL'
            ],
            'incorrect empty root' => [
                'merkle-root',
                'pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                'Incorrect empty-tree root'
            ]
        ];
    }

    #[DataProvider('invalidHeads')]
    /**
     * @throws Throwable
     */
    public function testSignatureInputRejectsInvalidHead(string $field, ?string $value, string $reason): void
    {
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage($reason);
        Cosignature::signatureInput([$field => $value] + self::EMPTY_HEAD);
    }
}
