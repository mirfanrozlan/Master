using System;

namespace SftpServer.Core
{
    public static class FriendlyNameGenerator
    {
        private static readonly string[] Adjectives = {
            "Swift", "Crimson", "Vibrant", "Lazy", "Golden", "Silent", "Friendly", "Clever",
            "Happy", "Cosmic", "Mystic", "Daring", "Jolly", "Bright", "Gentle", "Wild"
        };

        private static readonly string[] Nouns = {
            "Panda", "Apple", "Tiger", "Gorilla", "Penguin", "Falcon", "Koala", "Dolphin",
            "Fox", "Lion", "Rabbit", "Owl", "Deer", "Cheetah", "Beaver", "Squirrel"
        };

        private static readonly Random Rand = new Random();

        public static string Generate()
        {
            string adj = Adjectives[Rand.Next(Adjectives.Length)];
            string noun = Nouns[Rand.Next(Nouns.Length)];
            return $"{adj} {noun}";
        }
    }
}
